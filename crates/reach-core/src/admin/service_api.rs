//! Admin API handler for triggering a clean Reach Core service restart.
use super::{Admin, ApiError, audit};
use axum::{Json, extract::State, http::StatusCode};
use serde_json::{Value, json};
use std::{path::PathBuf, process::Stdio, sync::Arc, time::Duration};

pub(super) type RestartHook = Arc<dyn Fn() + Send + Sync>;

const RESTART_GRACE_DELAY_MS: u64 = 250;

#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

fn spawn_detached_restart(home_dir: PathBuf) {
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("Admin restart failed: cannot locate current executable");
        return;
    };
    let mut cmd = std::process::Command::new(exe);
    cmd.arg("--home")
        .arg(&home_dir)
        .arg("restart")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS and CREATE_NO_WINDOW are mutually exclusive on Windows (Win32 Error 87).
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    if let Err(err) = cmd.spawn() {
        eprintln!("Admin restart spawn failed: {err}");
    }
}

pub(super) async fn restart_service(
    State(admin): State<Admin>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    audit(&admin, "service.restart", "core").await;
    let hook = admin.restart_hook.clone();
    let home_dir = admin.hand.config.home_dir.clone();

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(RESTART_GRACE_DELAY_MS)).await;
        if let Some(cb) = hook {
            cb();
        } else {
            let _ = tokio::task::spawn_blocking(move || spawn_detached_restart(home_dir)).await;
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "restarting": true,
        })),
    ))
}
