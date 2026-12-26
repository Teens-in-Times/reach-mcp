//! Native Win32 system tray implementation using `windows-sys 0.61` (zero external GUI crates).
//!
//! Submodule layout:
//! - `icon_menu`: GDI tray icon rendering (`IconGuard`) and popup context menu construction.
//! - `actions`: window procedure (`wnd_proc`), menu command dispatch, and balloon notifications.
//! - `runtime`: foreground message loop (`run_tray_foreground`) and cross-process exit signal.
#![cfg(windows)]

mod actions;
mod icon_menu;
mod runtime;

pub(crate) use runtime::{run_tray_foreground, signal_tray_exit_windows};

use std::{ffi::OsStr, os::windows::ffi::OsStrExt, time::Duration};
use windows_sys::Win32::UI::WindowsAndMessaging::WM_APP;

pub(super) const CREATE_NO_WINDOW: u32 = 0x0800_0000;
pub(super) const TRAY_ICON_ID: u32 = 1;
pub(super) const WM_TRAY_REFRESH: u32 = WM_APP + 1;
pub(super) const WM_TRAY_ICON: u32 = WM_APP + 2;
pub(super) const WM_TRAY_NOTIFY: u32 = WM_APP + 3;
pub(super) const TRAY_CLASS_NAME: &str = "ReachTrayWindowClass";
pub(super) const POLL_INTERVAL: Duration = Duration::from_secs(10);
pub(super) const MAX_PENDING_BALLOONS: usize = 8;

pub(super) fn wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}
