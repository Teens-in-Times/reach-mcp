//! Admin API handler for triggering a clean Reach Core service restart.
use super::{Admin, ApiError, audit, fail};
use crate::config::ReachHome;
use axum::{Json, extract::State, http::StatusCode};
use serde_json::{Value, json};
use std::{
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{Arc, atomic::Ordering},
    time::Duration,
};

pub(super) type RestartHook = Arc<dyn Fn() + Send + Sync>;

const RESTART_GRACE_DELAY_MS: u64 = 250;

#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

pub(super) fn build_restart_command(exe: &Path, home_dir: &Path, config_file: &Path) -> Command {
    let mut cmd = Command::new(exe);
    let default_cfg = ReachHome::new(home_dir.to_path_buf()).config_file();
    if !config_file.as_os_str().is_empty() && config_file != default_cfg {
        cmd.arg("--config").arg(config_file);
    } else {
        cmd.arg("--home").arg(home_dir);
    }
    cmd.arg("restart")
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS and CREATE_NO_WINDOW are mutually exclusive on Windows (Win32 Error 87).
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    cmd
}

fn spawn_detached_restart(home_dir: PathBuf, config_file: PathBuf) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("Admin restart failed: cannot locate current executable");
        return false;
    };
    let mut cmd = build_restart_command(&exe, &home_dir, &config_file);
    if let Err(err) = cmd.spawn() {
        eprintln!("Admin restart spawn failed: {err}");
        return false;
    }
    true
}

pub(super) async fn restart_service(
    State(admin): State<Admin>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    if admin
        .restart_in_flight
        .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
        .is_err()
    {
        return Err(fail(
            StatusCode::CONFLICT,
            "A service restart is already in progress",
        ));
    }

    audit(&admin, "service.restart", "core").await;
    let hook = admin.restart_hook.clone();
    let home_dir = admin.hand.config.home_dir.clone();
    let config_file = admin.hand.config.config_file.clone();
    let in_flight = admin.restart_in_flight.clone();

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(RESTART_GRACE_DELAY_MS)).await;
        if let Some(cb) = hook {
            cb();
            in_flight.store(false, Ordering::SeqCst);
        } else {
            let spawned =
                tokio::task::spawn_blocking(move || spawn_detached_restart(home_dir, config_file))
                    .await
                    .unwrap_or(false);
            if !spawned {
                in_flight.store(false, Ordering::SeqCst);
            }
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn build_restart_command_propagates_non_default_config_path() {
        let exe = Path::new("/usr/local/bin/reach");
        let home = Path::new("/tmp/reach-home");
        let custom_cfg = Path::new("/tmp/reach-home/alt.json");
        let cmd = build_restart_command(exe, home, custom_cfg);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec!["--config", "/tmp/reach-home/alt.json", "restart"]
        );

        let default_cfg = home.join("config.json");
        let cmd2 = build_restart_command(exe, home, &default_cfg);
        let args2: Vec<String> = cmd2
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args2, vec!["--home", "/tmp/reach-home", "restart"]);
    }
}
