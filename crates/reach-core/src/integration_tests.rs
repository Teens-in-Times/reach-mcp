use super::*;
use serde_json::{Value, json};

fn setup() -> (tempfile::TempDir, engine::Hand) {
    setup_with(crate::ShellKind::default())
}
fn setup_with(shell: crate::ShellKind) -> (tempfile::TempDir, engine::Hand) {
    let root = tempfile::tempdir().unwrap();
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_cwd: root.path().to_owned(),
        shell,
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
        home_dir: (root.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file: root.path().join("credentials.json"),
        state_dir: root.path().join("state"),
        tickets_file: (root.path().join("state")).join("login-tickets.json"),
    };
    (root, engine::Hand::open(config).unwrap())
}

#[tokio::test]
async fn file_calls_generate_ids_and_retries_survive_recovery() {
    let (_root, hand) = setup();
    let args = json!({"path":"sample.txt","content":"alpha\n"});
    let first = hand.execute("Write", args.clone()).await.unwrap();
    assert_eq!(first["status"], "completed");
    let mut retry = args;
    retry["operation_id"] = first["id"].clone();
    assert_eq!(hand.execute("Write", retry).await.unwrap(), first);
    let read = hand
        .execute("Read", json!({"path":"sample.txt"}))
        .await
        .unwrap();
    let stale=hand.execute("Edit",json!({"path":"sample.txt","old_string":"alpha","new_string":"beta","expected_sha256":"wrong"})).await.unwrap();
    assert_eq!(stale["status"], "failed");
    let edit=hand.execute("Edit",json!({"path":"sample.txt","old_string":"alpha","new_string":"beta","expected_sha256":read["sha256"]})).await.unwrap();
    assert_eq!(edit["status"], "completed");
    let rec = hand.execute("Recover", json!({"last":true})).await.unwrap();
    assert_eq!(rec["source_task_id"], edit["id"]);
}

#[cfg(windows)]
#[tokio::test]
async fn windows_shell_cwd_unicode_and_deadline() {
    let (root, hand) = setup();
    let a = root.path().join("a");
    let b = root.path().join("b");
    std::fs::create_dir_all(&a).unwrap();
    std::fs::create_dir_all(&b).unwrap();
    let (a, b) = tokio::join!(
        hand.execute(
            "Shell",
            json!({"cwd":a,"command":"Write-Output ((Get-Location).Path); Write-Output '东京测试'"})
        ),
        hand.execute(
            "Shell",
            json!({"cwd":b,"command":"Write-Output ((Get-Location).Path)"})
        )
    );
    let a = a.unwrap();
    let b = b.unwrap();
    assert_eq!(a["exit_code"], 0, "{a}");
    assert!(a["stdout"].as_str().unwrap().contains("东京测试"));
    assert!(a["stdout"].as_str().unwrap().contains("\\a"));
    assert!(b["stdout"].as_str().unwrap().contains("\\b"));
    let timed = hand
        .execute(
            "Shell",
            json!({"command":"Start-Sleep -Seconds 20","timeout_seconds":1}),
        )
        .await
        .unwrap();
    assert!(
        timed["error"]["message"]
            .as_str()
            .unwrap_or("")
            .contains("timed out"),
        "expected timeout error: {timed}"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn cancellation_owns_and_terminates_descendants() {
    use windows_sys::Win32::{
        Foundation::CloseHandle,
        System::Threading::{GetExitCodeProcess, OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION},
    };
    let (root, hand) = setup();
    let pid_file = root.path().join("child.pid");
    let command = format!(
        "$child=Start-Process -FilePath powershell.exe -ArgumentList '-NoProfile','-NonInteractive','-Command','Start-Sleep -Seconds 40' -WindowStyle Hidden -PassThru; Set-Content -LiteralPath '{}' -Value $child.Id; Start-Sleep -Seconds 40",
        pid_file.display()
    );
    let proc_rec = hand
        .execute("ProcOpen", json!({"command":command,"pty":false}))
        .await
        .unwrap();
    let id_str = proc_rec["id"].as_str().unwrap().to_owned();
    let uuid = hand.terminals.resolve_owned("test", &id_str).unwrap();
    let mut child_pid = None;
    for _ in 0..200 {
        child_pid = std::fs::read_to_string(&pid_file)
            .ok()
            .and_then(|s| s.trim().parse::<u32>().ok());
        if child_pid.is_some() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let pid = child_pid.expect("Child PID was not fully published");
    let closed = hand.terminals.close("test", uuid).unwrap();
    assert!(!closed.state.active());
    let mut alive = true;
    for _ in 0..40 {
        alive = unsafe {
            let handle = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid);
            if handle.is_null() {
                false
            } else {
                let mut code = 0;
                let ok = GetExitCodeProcess(handle, &mut code);
                CloseHandle(handle);
                ok != 0 && code == 259
            }
        };
        if !alive {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(!alive, "Descendant process survived cancellation");
}

#[cfg(windows)]
#[tokio::test]
async fn cmd_shell_runs_gated_utf8_commands_with_exit_codes() {
    let (_root, hand) = setup_with(crate::ShellKind::Cmd);
    let ok = hand
        .execute(
            "Sh",
            json!({"command":"echo reach-cmd-ok! & echo (paren & echo 东京"}),
        )
        .await
        .unwrap();
    assert_eq!(ok["exit_code"], 0);
    let stdout = ok["stdout"].as_str().unwrap();
    assert!(stdout.contains("reach-cmd-ok!"), "{stdout}");
    assert!(stdout.contains("(paren"), "{stdout}");
    let failed = hand
        .execute("Sh", json!({"command":"exit 3"}))
        .await
        .unwrap();
    assert_eq!(failed["exit_code"], 3);
}

#[cfg(windows)]
#[tokio::test]
async fn powershell_propagates_native_and_cmdlet_exit_codes() {
    for kind in [crate::ShellKind::Powershell, crate::ShellKind::Auto] {
        let (_root, hand) = setup_with(kind);
        let native_fail = hand
            .execute("Sh", json!({"command":"cmd /c exit 42"}))
            .await
            .unwrap();
        assert_eq!(native_fail["exit_code"], 42, "{kind:?}: {native_fail}");
        let recovered = hand
            .execute(
                "Sh",
                json!({"command":"cmd /c exit 42; Write-Output 'recovered'"}),
            )
            .await
            .unwrap();
        assert_eq!(recovered["exit_code"], 0, "{kind:?}: {recovered}");
        assert!(recovered["stdout"].as_str().unwrap().contains("recovered"));
        let cmdlet_fail = hand
            .execute(
                "Sh",
                json!({"command":"Get-Item 'Z:\\definitely_missing_reach_p0_test'"}),
            )
            .await
            .unwrap();
        assert_eq!(cmdlet_fail["exit_code"], 1, "{kind:?}: {cmdlet_fail}");
    }
}

#[cfg(windows)]
#[tokio::test]
async fn bash_shell_runs_when_git_bash_installed() {
    if crate::config::detected_shells().bash_path.is_none() {
        eprintln!("Git Bash not detected; skipping");
        return;
    }
    let (_root, hand) = setup_with(crate::ShellKind::Bash);
    let ok = hand
        .execute("Sh", json!({"command":"printf 'bash-ok\\n'"}))
        .await
        .unwrap();
    assert_eq!(ok["exit_code"], 0, "{ok}");
    assert!(ok["stdout"].as_str().unwrap().contains("bash-ok"));
    let fail = hand
        .execute("Sh", json!({"command":"exit 9"}))
        .await
        .unwrap();
    assert_eq!(fail["exit_code"], 9, "{fail}");
}

#[cfg(windows)]
#[tokio::test]
async fn shell_supports_per_call_env_override_and_head_tail_preview_with_poll_tail() {
    let (_root, hand) = setup();
    let env_run = hand
        .execute(
            "Sh",
            json!({
                "shell": "cmd",
                "env": {"REACH_ONE_SHOT_ENV": "custom-42"},
                "command": "echo VALUE=%REACH_ONE_SHOT_ENV%"
            }),
        )
        .await
        .unwrap();
    assert_eq!(env_run["exit_code"], 0, "{env_run}");
    assert!(
        env_run["stdout"]
            .as_str()
            .unwrap()
            .contains("VALUE=custom-42")
    );
    let big = hand
        .execute(
            "Sh",
            json!({
                "command": "Write-Output 'HEAD_MARKER'; 1..2000 | ForEach-Object { Write-Output ('line_' + $_ + '_' + ('x'*40)) }; Write-Output 'TAIL_MARKER'"
            }),
        )
        .await
        .unwrap();
    assert_eq!(big["exit_code"], 0, "{big}");
    assert_eq!(big["truncated"], true);
    assert!(big["stdout"].as_str().unwrap().contains("HEAD_MARKER"));
    assert!(big["spill_key"].as_str().is_some());
}

#[cfg(windows)]
#[tokio::test]
async fn pwsh_shell_runs_when_installed() {
    let probe = std::process::Command::new("pwsh.exe")
        .args(["-NoLogo", "-NoProfile", "-Command", "exit 0"])
        .stdout(std::process::Stdio::null())
        .stderr(std::process::Stdio::null())
        .status();
    if !matches!(probe, Ok(status) if status.success()) {
        eprintln!("pwsh.exe is not installed; skipping");
        return;
    }
    let (_root, hand) = setup_with(crate::ShellKind::Pwsh);
    let ok = hand
        .execute("Sh", json!({"command":"Write-Output 'pwsh-ok'"}))
        .await
        .unwrap();
    assert_eq!(ok["exit_code"], 0);
    assert!(ok["stdout"].as_str().unwrap().contains("pwsh-ok"));
}

#[test]
fn catalog_is_small_and_ids_are_not_required_for_mutations() {
    let tools = catalog::tools();
    assert_eq!(tools.len(), 16);
    assert!(serde_json::to_vec(&tools).unwrap().len() < 46000);
    for tool in tools {
        if matches!(
            tool.name.as_ref(),
            "Write" | "Edit" | "Delete" | "Rename" | "Sh"
        ) {
            assert!(
                !tool
                    .input_schema
                    .get("required")
                    .and_then(Value::as_array)
                    .is_some_and(|r| r.contains(&Value::String("operation_id".into())))
            );
        }
    }
}

#[cfg(windows)]
#[tokio::test]
async fn running_output_pages_and_stdin_do_not_rerun_the_command() {
    let (_root, hand) = setup();
    let proc_rec = hand
        .execute(
            "ProcOpen",
            json!({
                "command": "[Console]::WriteLine('READY'); $line=[Console]::ReadLine(); [Console]::WriteLine('INPUT='+$line)",
                "pty": false
            }),
        )
        .await
        .unwrap();
    let id = proc_rec["id"].clone();
    let mut cursor = 0u64;
    let mut saw_ready = false;
    for _ in 0..200 {
        let r = hand
            .execute(
                "ProcRead",
                json!({"id": id, "cursor": cursor, "wait_ms": 100}),
            )
            .await
            .unwrap();
        if let Some(st) = r.get("stream") {
            cursor = st["next_cursor"].as_u64().unwrap_or(cursor);
            if st["text"].as_str().unwrap_or("").contains("READY") {
                saw_ready = true;
                break;
            }
        }
    }
    assert!(saw_ready, "expected READY output");
    hand.execute(
        "ProcSend",
        json!({"id": id, "text": "hello\n", "eof": true, "wait_ms": 5000}),
    )
    .await
    .unwrap();
    let mut collected = String::new();
    for _ in 0..50 {
        let r = hand
            .execute(
                "ProcRead",
                json!({"id": id, "cursor": cursor, "wait_ms": 100}),
            )
            .await
            .unwrap();
        if let Some(st) = r.get("stream") {
            cursor = st["next_cursor"].as_u64().unwrap_or(cursor);
            collected.push_str(st["text"].as_str().unwrap_or(""));
        }
        if collected.contains("INPUT=hello") || r["state"] == "exited" {
            break;
        }
    }
    assert!(collected.contains("INPUT=hello"), "{collected}");
    assert!(!collected.contains("READY"), "{collected}");
}

#[cfg(windows)]
#[tokio::test]
async fn restricted_token_and_job_limits_execute_shell_cleanly() {
    let root = tempfile::tempdir().unwrap();
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        default_cwd: root.path().to_path_buf(),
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
        home_dir: (root.path().join("state")).clone(),
        config_file: Default::default(),
        auth_file: root.path().join("credentials.json"),
        state_dir: root.path().join("state"),
        tickets_file: (root.path().join("state")).join("login-tickets.json"),
    };
    let hand = engine::Hand::open(config).unwrap();
    let out = hand
        .execute(
            "Sh",
            json!({"command": "Write-Output RESTRICTED_OK", "timeout_s": 15}),
        )
        .await
        .unwrap();
    assert_eq!(out["exit_code"], 0, "{out}");
    assert!(
        out["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("RESTRICTED_OK"),
        "{out}"
    );
}

#[cfg(windows)]
#[tokio::test]
async fn v041_running_shell_returns_live_tail_preview_and_utf8_python_env() {
    let (_root, hand) = setup();
    let env_check = hand
        .execute(
            "Sh",
            json!({"command": "Write-Output ($env:PYTHONUTF8 + ':' + $env:PYTHONIOENCODING)"}),
        )
        .await
        .unwrap();
    assert_eq!(env_check["exit_code"], 0, "{env_check}");
    assert!(
        env_check["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("1:utf-8"),
        "{env_check}"
    );

    // Running piped proc exposes live output so callers aren't blind while waiting.
    let running = hand
        .execute(
            "ProcOpen",
            json!({
                "command": "[Console]::WriteLine('LIVE_FRAME_42'); [Console]::Out.Flush(); Start-Sleep -Seconds 30",
                "pty": false
            }),
        )
        .await
        .unwrap();
    let pid = running["id"].as_str().unwrap().to_owned();
    let uuid = hand.terminals.resolve_owned("test", &pid).unwrap();
    let mut saw_live = false;
    for _ in 0..30 {
        let rep = hand
            .execute("ProcRead", json!({"id": pid, "wait_ms": 100}))
            .await
            .unwrap();
        if let Some(txt) = rep["stream"]["text"].as_str()
            && txt.contains("LIVE_FRAME_42")
        {
            saw_live = true;
            break;
        }
    }
    let _ = hand.terminals.close("test", uuid);
    assert!(saw_live, "expected live output on running proc");
}

#[cfg(windows)]
#[tokio::test]
async fn pwsh_warm_pool_matches_cold_semantics() {
    if !crate::config::detected_shells().pwsh {
        return;
    }
    let (root, hand) = setup_with(crate::ShellKind::Pwsh);
    let bracket_dir = root.path().join("dir[1]");
    std::fs::create_dir_all(&bracket_dir).unwrap();
    hand.warm_shell_pool();

    async fn wait_warm(hand: &crate::engine::Hand) -> bool {
        for _ in 0..200 {
            if hand.has_warm_shell_standby() {
                return true;
            }
            tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        }
        false
    }
    assert!(
        wait_warm(&hand).await,
        "warm pwsh standby did not become ready"
    );

    // 1. CWD with literal brackets, clean path (no \\?\), and zero leaked bootstrap variables.
    let ok = hand
        .execute(
            "Sh",
            json!({
                "cwd": bracket_dir,
                "command": "Write-Output \"PWD=$($PWD.Path)|NET=$([IO.Directory]::GetCurrentDirectory())|LEAK=$($null -ne $d -or $null -ne $raw -or $null -ne $cwd -or $null -ne $cmd)\""
            }),
        )
        .await
        .unwrap();
    assert_eq!(ok["exit_code"], 0, "{ok}");
    let out = ok["stdout"].as_str().unwrap_or("");
    assert!(out.contains("dir[1]"), "{out}");
    assert!(!out.contains(r"\\?\"), "{out}");
    assert!(out.contains("LEAK=False"), "{out}");

    // Wait for background replenishment so every subsequent case also hits the warm pool.
    assert!(wait_warm(&hand).await);
    let native_fail = hand
        .execute("Sh", json!({"command": "cmd /c exit 5"}))
        .await
        .unwrap();
    assert_eq!(native_fail["exit_code"], 5, "{native_fail}");

    assert!(wait_warm(&hand).await);
    let recovered = hand
        .execute(
            "Sh",
            json!({"command": "cmd /c exit 5; Write-Output 'recovered'"}),
        )
        .await
        .unwrap();
    assert_eq!(recovered["exit_code"], 0, "{recovered}");
    assert!(
        recovered["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("recovered")
    );

    assert!(wait_warm(&hand).await);
    let write_err = hand
        .execute("Sh", json!({"command": "Write-Error 'ps-err'"}))
        .await
        .unwrap();
    assert_eq!(write_err["exit_code"], 1, "{write_err}");

    assert!(wait_warm(&hand).await);
    let thrown = hand
        .execute("Sh", json!({"command": "throw 'boom'"}))
        .await
        .unwrap();
    assert_eq!(thrown["exit_code"], 1, "{thrown}");

    assert!(wait_warm(&hand).await);
    let explicit_exit = hand
        .execute("Sh", json!({"command": "exit 7"}))
        .await
        .unwrap();
    assert_eq!(explicit_exit["exit_code"], 7, "{explicit_exit}");

    assert!(wait_warm(&hand).await);
    let syntax_err = hand
        .execute("Sh", json!({"command": "if ("}))
        .await
        .unwrap();
    assert_eq!(syntax_err["exit_code"], 1, "{syntax_err}");
    assert!(!syntax_err["stderr"].as_str().unwrap_or("").is_empty());

    assert!(wait_warm(&hand).await);
    let env_out = hand
        .execute(
            "Sh",
            json!({
                "command": "Write-Output \"$env:REACH_WARM_TEST|$env:PYTHONUTF8\"",
                "env": {"REACH_WARM_TEST": "ok42", "PYTHONUTF8": "0"}
            }),
        )
        .await
        .unwrap();
    assert_eq!(env_out["exit_code"], 0, "{env_out}");
    assert!(
        env_out["stdout"].as_str().unwrap_or("").contains("ok42|0"),
        "{env_out}"
    );

    hand.shutdown_shell_pool();
    assert!(!hand.has_warm_shell_standby());
}
