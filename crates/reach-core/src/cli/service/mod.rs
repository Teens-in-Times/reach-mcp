//! User-level OS service registration (`reach service {install,uninstall,status,start,stop}`).
//!
//! - Windows: Task Scheduler XML via `schtasks.exe` with explicit current `<UserId>` (no UAC).
//! - Linux: `~/.config/systemd/user/reach.service` via `systemctl --user`.
//! - macOS: `~/Library/LaunchAgents/io.reach.core.plist` via `launchctl`.
//!
//! Submodule layout:
//! - `backend`: OS-specific install, uninstall, start, stop, and status commands.
//! - `templates`: Task Scheduler XML, systemd unit, and launchd plist renderers.
//! - `tests`: template and escaping unit tests (compiled under `#[cfg(test)]`).

mod backend;
mod templates;
#[cfg(test)]
mod tests;

pub(crate) use backend::query_service_status;
#[cfg_attr(not(test), allow(unused_imports))]
pub(crate) use templates::{
    render_launchd_plist, render_systemd_user_unit, render_windows_core_task_xml,
    render_windows_install_tasks, render_windows_tray_task_xml,
};

use super::args::ServiceCommand;
use anyhow::Result;
use reach_core::ReachHome;
use serde::{Deserialize, Serialize};

#[allow(dead_code)]
pub(crate) const WINDOWS_CORE_TASK: &str = "ReachCore";
#[allow(dead_code)]
pub(crate) const WINDOWS_TRAY_TASK: &str = "ReachTray";
#[allow(dead_code)]
pub(crate) const SYSTEMD_UNIT_NAME: &str = "reach.service";
#[allow(dead_code)]
pub(crate) const LAUNCHD_LABEL: &str = "io.reach.core";

#[derive(Clone, Debug, Serialize, Deserialize)]
pub(crate) struct ServiceStatusInfo {
    pub(crate) manager: &'static str,
    pub(crate) installed: bool,
    pub(crate) tray_installed: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub(crate) detail: Option<String>,
}

pub(crate) fn cmd_service(home: &ReachHome, command: ServiceCommand) -> Result<()> {
    match command {
        ServiceCommand::Status => {
            let status = query_service_status(home);
            println!("{}", serde_json::to_string_pretty(&status)?);
            Ok(())
        }
        ServiceCommand::Install { no_tray } => backend::install_service(home, no_tray),
        ServiceCommand::Uninstall => backend::uninstall_service(home),
        ServiceCommand::Start => backend::start_service(),
        ServiceCommand::Stop => backend::stop_service(home),
    }
}
