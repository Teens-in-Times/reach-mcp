use super::*;
use serde_json::{Value, json};

fn setup() -> (tempfile::TempDir, engine::Hand) {
    setup_with(crate::ShellKind::default())
}
fn setup_with(shell: crate::ShellKind) -> (tempfile::TempDir, engine::Hand) {
    let root = tempfile::tempdir().unwrap();
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        auth_file: root.path().join("credentials.json"),
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell,
        exec_limits: Default::default(),
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
        default_cwd: root.path().to_owned(),
        state_dir: root.path().join("state"),
        ssh: None,
    };
    (root, engine::Hand::open(config).unwrap())
}

#[tokio::test]
async fn file_calls_generate_ids_and_retries_survive_recovery() {
    let (_root, hand) = setup();
    let args = json!({"path":"sample.txt","update":{"content":"alpha\n","mode":"create"}});
    let first = hand.execute("Write", args.clone()).await.unwrap();
    assert_eq!(first["status"], "completed");
    let mut retry = args;
    retry["operation_id"] = first["task_id"].clone();
    assert_eq!(hand.execute("Write", retry).await.unwrap(), first);
    let read = hand
        .execute("Read", json!({"paths":["sample.txt"]}))
        .await
        .unwrap();
    let stale=hand.execute("Edit",json!({"path":"sample.txt","old_string":"alpha","new_string":"beta","expected_sha256":"wrong"})).await.unwrap();
    assert_eq!(stale["status"], "failed");
    let edit=hand.execute("Edit",json!({"path":"sample.txt","old_string":"alpha","new_string":"beta","expected_sha256":read["files"][0]["sha256"]})).await.unwrap();
    assert_eq!(edit["status"], "completed");
    let list = hand.execute("Tasks", json!({"limit":1})).await.unwrap();
    assert_eq!(list["tasks"].as_array().unwrap().len(), 1);
    let get = hand
        .execute("Tasks", json!({"task_id":edit["task_id"]}))
        .await
        .unwrap();
    assert_eq!(get, edit);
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
    assert_eq!(a["status"], "completed");
    assert!(a["result"]["stdout"].as_str().unwrap().contains("东京测试"));
    assert!(a["result"]["stdout"].as_str().unwrap().contains("\\a"));
    assert!(b["result"]["stdout"].as_str().unwrap().contains("\\b"));
    let timed = hand
        .execute(
            "Shell",
            json!({"command":"Start-Sleep -Seconds 20","timeout_seconds":1}),
        )
        .await
        .unwrap();
    assert_eq!(timed["status"], "timed_out");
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
    let task = hand
        .execute("Shell", json!({"command":command,"wait_seconds":0}))
        .await
        .unwrap();
    let id = task["task_id"].clone();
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
    let cancelled = hand.execute("Cancel", json!({"task_id":id})).await.unwrap();
    assert_eq!(cancelled["status"], "cancelled");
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
            "Shell",
            json!({"command":"echo reach-cmd-ok! & echo (paren & echo 东京"}),
        )
        .await
        .unwrap();
    assert_eq!(ok["status"], "completed");
    let stdout = ok["result"]["stdout"].as_str().unwrap();
    assert!(stdout.contains("reach-cmd-ok!"), "{stdout}");
    assert!(stdout.contains("(paren"), "{stdout}");
    // chcp cannot redirect cmd builtin output on pipes: non-ASCII echoes stay in the
    // OEM codepage and surface through the honest encoding_errors/base64 contract.
    assert!(
        ok["result"]["stdout_encoding_errors"].as_bool().unwrap(),
        "{ok}"
    );
    let failed = hand
        .execute("Shell", json!({"command":"exit 3"}))
        .await
        .unwrap();
    assert_eq!(failed["status"], "failed");
    assert_eq!(failed["result"]["exit_code"], 3);
}

#[cfg(windows)]
#[tokio::test]
async fn powershell_propagates_native_and_cmdlet_exit_codes() {
    for kind in [crate::ShellKind::Powershell, crate::ShellKind::Auto] {
        let (_root, hand) = setup_with(kind);
        let native_fail = hand
            .execute("Shell", json!({"command":"cmd /c exit 42"}))
            .await
            .unwrap();
        assert_eq!(native_fail["status"], "failed", "{kind:?}: {native_fail}");
        assert_eq!(
            native_fail["result"]["exit_code"], 42,
            "{kind:?}: {native_fail}"
        );
        let recovered = hand
            .execute(
                "Shell",
                json!({"command":"cmd /c exit 42; Write-Output 'recovered'"}),
            )
            .await
            .unwrap();
        assert_eq!(recovered["status"], "completed", "{kind:?}: {recovered}");
        assert!(
            recovered["result"]["stdout"]
                .as_str()
                .unwrap()
                .contains("recovered")
        );
        let cmdlet_fail = hand
            .execute(
                "Shell",
                json!({"command":"Get-Item 'Z:\\definitely_missing_reach_p0_test'"}),
            )
            .await
            .unwrap();
        assert_eq!(cmdlet_fail["status"], "failed", "{kind:?}: {cmdlet_fail}");
        assert_eq!(cmdlet_fail["result"]["exit_code"], 1);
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
        .execute("Shell", json!({"command":"printf 'bash-ok\\n'"}))
        .await
        .unwrap();
    assert_eq!(ok["status"], "completed", "{ok}");
    assert!(ok["result"]["stdout"].as_str().unwrap().contains("bash-ok"));
    let fail = hand
        .execute("Shell", json!({"command":"exit 9"}))
        .await
        .unwrap();
    assert_eq!(fail["status"], "failed", "{fail}");
    assert_eq!(fail["result"]["exit_code"], 9);
}

#[cfg(windows)]
#[tokio::test]
async fn shell_supports_per_call_env_override_and_head_tail_preview_with_poll_tail() {
    let (_root, hand) = setup();
    let env_run = hand
        .execute(
            "Shell",
            json!({
                "shell": "cmd",
                "env": {"REACH_ONE_SHOT_ENV": "custom-42"},
                "command": "echo VALUE=%REACH_ONE_SHOT_ENV%"
            }),
        )
        .await
        .unwrap();
    assert_eq!(env_run["status"], "completed", "{env_run}");
    assert!(
        env_run["result"]["stdout"]
            .as_str()
            .unwrap()
            .contains("VALUE=custom-42")
    );
    let big = hand
        .execute(
            "Shell",
            json!({
                "command": "Write-Output 'HEAD_MARKER'; 1..600 | ForEach-Object { Write-Output ('line_' + $_ + '_' + ('x'*40)) }; Write-Output 'TAIL_MARKER'"
            }),
        )
        .await
        .unwrap();
    assert_eq!(big["status"], "completed", "{big}");
    assert_eq!(big["result"]["output_truncated"], true);
    assert!(
        big["result"]["stdout"]
            .as_str()
            .unwrap()
            .contains("HEAD_MARKER")
    );
    assert!(
        big["result"]["stdout_tail"]
            .as_str()
            .unwrap()
            .contains("TAIL_MARKER")
    );
    let polled_tail = hand
        .execute(
            "Poll",
            json!({"task_id": big["task_id"], "tail": true, "limit": 256}),
        )
        .await
        .unwrap();
    assert!(
        polled_tail["output"]["stdout"]["text"]
            .as_str()
            .unwrap()
            .contains("TAIL_MARKER")
    );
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
        .execute("Shell", json!({"command":"Write-Output 'pwsh-ok'"}))
        .await
        .unwrap();
    assert_eq!(ok["status"], "completed");
    assert!(ok["result"]["stdout"].as_str().unwrap().contains("pwsh-ok"));
}

#[test]
fn catalog_is_small_and_ids_are_not_required_for_mutations() {
    let tools = catalog::tools();
    assert_eq!(tools.len(), 22);
    assert!(serde_json::to_vec(&tools).unwrap().len() < 38000);
    for tool in tools {
        if matches!(
            tool.name.as_ref(),
            "Write" | "Edit" | "Delete" | "Rename" | "Shell"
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
    let task=hand.execute("Shell",json!({"command":"[Console]::WriteLine('READY'); $line=[Console]::ReadLine(); [Console]::WriteLine('INPUT='+$line)","keep_stdin":true,"wait_seconds":0})).await.unwrap();
    let id = task["task_id"].clone();
    let mut first = Value::Null;
    for _ in 0..200 {
        first = hand
            .execute("Poll", json!({"task_id":id,"limit":12000}))
            .await
            .unwrap();
        if first["output"]["stdout"]["text"]
            .as_str()
            .unwrap()
            .contains("READY")
        {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    assert!(
        first["output"]["stdout"]["text"]
            .as_str()
            .unwrap()
            .contains("READY")
    );
    hand.execute("Input", json!({"task_id":id,"text":"hello\n","eof":true}))
        .await
        .unwrap();
    let confirmed = hand
        .execute("Tasks", json!({"task_id":id,"wait_seconds":10}))
        .await
        .unwrap();
    assert_eq!(confirmed["status"], "completed");
    let finished = hand
        .execute(
            "Poll",
            json!({"task_id":id,"stdout_offset":first["output"]["stdout"]["next_offset"]}),
        )
        .await
        .unwrap();
    assert_eq!(finished["task_id"], id);
    assert!(
        finished["output"]["stdout"]["text"]
            .as_str()
            .unwrap()
            .contains("INPUT=hello")
    );
    assert!(
        !finished["output"]["stdout"]["text"]
            .as_str()
            .unwrap()
            .contains("READY")
    );
}

#[cfg(windows)]
#[tokio::test]
async fn restricted_token_and_job_limits_execute_shell_cleanly() {
    let root = tempfile::tempdir().unwrap();
    let config = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        auth_file: root.path().join("credentials.json"),
        default_cwd: root.path().to_path_buf(),
        state_dir: root.path().join("state"),
        ssh: None,
        requests_per_minute: 240,
        admin: None,
        protected_paths: vec![],
        shell: Default::default(),
        exec_limits: crate::config::ExecLimits {
            max_processes: 64,
            max_memory_mb: Some(1024),
            restricted_token: true,
        },
        durability: Default::default(),
        js_engine: Default::default(),
        default_max_output_tokens: None,
    };
    let hand = engine::Hand::open(config).unwrap();
    let out = hand
        .execute(
            "Shell",
            json!({"command": "Write-Output RESTRICTED_OK", "wait_seconds": 15}),
        )
        .await
        .unwrap();
    assert_eq!(out["status"], "completed", "{out}");
    assert!(
        out["result"]["stdout"]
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
            "Shell",
            json!({"command": "Write-Output ($env:PYTHONUTF8 + ':' + $env:PYTHONIOENCODING)"}),
        )
        .await
        .unwrap();
    assert_eq!(env_check["status"], "completed", "{env_check}");
    assert!(
        env_check["result"]["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("1:utf-8"),
        "{env_check}"
    );

    // Running Shell / Tasks returns live stdout_tail so callers aren't blind while waiting
    let running = hand
        .execute(
            "Shell",
            json!({
                "command": "[Console]::WriteLine('LIVE_FRAME_42'); [Console]::Out.Flush(); Start-Sleep -Seconds 30",
                "wait_seconds": 0
            }),
        )
        .await
        .unwrap();
    let tid = running["task_id"].as_str().unwrap().to_owned();
    let mut saw_live = false;
    for _ in 0..30 {
        let rep = hand
            .execute("Tasks", json!({"task_id": tid, "wait_seconds": 0}))
            .await
            .unwrap();
        if rep["live"]["stdout_tail"]
            .as_str()
            .is_some_and(|s| s.contains("LIVE_FRAME_42"))
        {
            assert!(rep["live"]["stdout_bytes"].as_u64().unwrap_or(0) > 0);
            saw_live = true;
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    }
    let _ = hand.execute("Cancel", json!({"task_id": tid})).await;
    assert!(saw_live, "expected live stdout_tail on running task");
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
            "Shell",
            json!({
                "cwd": bracket_dir,
                "command": "Write-Output \"PWD=$($PWD.Path)|NET=$([IO.Directory]::GetCurrentDirectory())|LEAK=$($null -ne $d -or $null -ne $raw -or $null -ne $cwd -or $null -ne $cmd)\""
            }),
        )
        .await
        .unwrap();
    assert_eq!(ok["status"], "completed", "{ok}");
    let out = ok["result"]["stdout"].as_str().unwrap_or("");
    assert!(out.contains("dir[1]"), "{out}");
    assert!(!out.contains(r"\\?\"), "{out}");
    assert!(out.contains("LEAK=False"), "{out}");

    // Wait for background replenishment so every subsequent case also hits the warm pool.
    assert!(wait_warm(&hand).await);
    let native_fail = hand
        .execute("Shell", json!({"command": "cmd /c exit 5"}))
        .await
        .unwrap();
    assert_eq!(native_fail["status"], "failed", "{native_fail}");
    assert_eq!(native_fail["result"]["exit_code"], 5, "{native_fail}");

    assert!(wait_warm(&hand).await);
    let recovered = hand
        .execute(
            "Shell",
            json!({"command": "cmd /c exit 5; Write-Output 'recovered'"}),
        )
        .await
        .unwrap();
    assert_eq!(recovered["status"], "completed", "{recovered}");
    assert_eq!(recovered["result"]["exit_code"], 0, "{recovered}");
    assert!(
        recovered["result"]["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("recovered")
    );

    assert!(wait_warm(&hand).await);
    let write_err = hand
        .execute("Shell", json!({"command": "Write-Error 'ps-err'"}))
        .await
        .unwrap();
    assert_eq!(write_err["status"], "failed", "{write_err}");
    assert_eq!(write_err["result"]["exit_code"], 1, "{write_err}");

    assert!(wait_warm(&hand).await);
    let thrown = hand
        .execute("Shell", json!({"command": "throw 'boom'"}))
        .await
        .unwrap();
    assert_eq!(thrown["status"], "failed", "{thrown}");
    assert_eq!(thrown["result"]["exit_code"], 1, "{thrown}");

    assert!(wait_warm(&hand).await);
    let explicit_exit = hand
        .execute("Shell", json!({"command": "exit 7"}))
        .await
        .unwrap();
    assert_eq!(explicit_exit["status"], "failed", "{explicit_exit}");
    assert_eq!(explicit_exit["result"]["exit_code"], 7, "{explicit_exit}");

    assert!(wait_warm(&hand).await);
    let syntax_err = hand
        .execute("Shell", json!({"command": "if ("}))
        .await
        .unwrap();
    assert_eq!(syntax_err["status"], "failed", "{syntax_err}");
    assert_eq!(syntax_err["result"]["exit_code"], 1, "{syntax_err}");
    assert!(
        !syntax_err["result"]["stderr"]
            .as_str()
            .unwrap_or("")
            .is_empty()
    );

    assert!(wait_warm(&hand).await);
    let env_out = hand
        .execute(
            "Shell",
            json!({
                "command": "Write-Output \"$env:REACH_WARM_TEST|$env:PYTHONUTF8\"",
                "env": {"REACH_WARM_TEST": "ok42", "PYTHONUTF8": "0"}
            }),
        )
        .await
        .unwrap();
    assert_eq!(env_out["status"], "completed", "{env_out}");
    assert!(
        env_out["result"]["stdout"]
            .as_str()
            .unwrap_or("")
            .contains("ok42|0"),
        "{env_out}"
    );

    hand.shutdown_shell_pool();
    assert!(!hand.has_warm_shell_standby());
}
