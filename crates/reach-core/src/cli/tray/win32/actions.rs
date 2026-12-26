//! Win32 tray context actions, balloon notification queue, and window procedure.

use super::super::state::{
    IDM_EXIT, IDM_OPEN_CONSOLE, IDM_OPEN_HOME, IDM_RESTART, IDM_STATUS_SUMMARY, IDM_STOP,
    MenuState, TraySnapshot, copy_utf16_fixed, format_status_summary, format_tooltip,
    probe_tray_snapshot,
};
use super::{
    CREATE_NO_WINDOW, MAX_PENDING_BALLOONS, TRAY_ICON_ID, WM_TRAY_ICON, WM_TRAY_NOTIFY,
    WM_TRAY_REFRESH, icon_menu,
};
use crate::cli::{args::load_and_validate_config, status::cmd_ui};
use anyhow::{Context, ensure};
use reach_core::ReachHome;
use std::{
    collections::VecDeque,
    os::windows::process::CommandExt,
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
};
use windows_sys::Win32::{
    Foundation::{HWND, LPARAM, LRESULT, WPARAM},
    UI::{
        Shell::{
            NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
            NOTIFYICONDATAW, Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            DefWindowProcW, DestroyWindow, GWLP_USERDATA, GetWindowLongPtrW, HICON, PostMessageW,
            PostQuitMessage, SetWindowLongPtrW, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY,
            WM_LBUTTONDBLCLK, WM_RBUTTONUP,
        },
    },
};

pub(super) struct PendingBalloon {
    pub(super) title: String,
    pub(super) body: String,
}

pub(super) struct TrayContext {
    pub(super) home: ReachHome,
    pub(super) config_override: Option<PathBuf>,
    pub(super) icon: HICON,
    pub(super) taskbar_created_msg: u32,
    pub(super) snapshot: Arc<Mutex<TraySnapshot>>,
    pub(super) busy: Arc<AtomicBool>,
    pub(super) closing: Arc<AtomicBool>,
    pub(super) pending_balloon: Arc<Mutex<VecDeque<PendingBalloon>>>,
}

impl TrayContext {
    fn current_snapshot(&self) -> TraySnapshot {
        self.snapshot.lock().map(|g| g.clone()).unwrap_or_default()
    }

    fn nid_base(&self, hwnd: HWND) -> NOTIFYICONDATAW {
        let mut nid: NOTIFYICONDATAW = unsafe { std::mem::zeroed() };
        nid.cbSize = std::mem::size_of::<NOTIFYICONDATAW>() as u32;
        nid.hWnd = hwnd;
        nid.uID = TRAY_ICON_ID;
        nid.uCallbackMessage = WM_TRAY_ICON;
        nid.hIcon = self.icon;
        nid
    }

    pub(super) fn add_icon(&self, hwnd: HWND) {
        let mut nid = self.nid_base(hwnd);
        nid.uFlags = NIF_MESSAGE | NIF_ICON | NIF_TIP;
        let tip = format_tooltip(&self.current_snapshot());
        copy_utf16_fixed(&mut nid.szTip, &tip);
        unsafe {
            Shell_NotifyIconW(NIM_ADD, &nid);
        }
    }

    fn update_tooltip(&self, hwnd: HWND) {
        let mut nid = self.nid_base(hwnd);
        nid.uFlags = NIF_TIP | NIF_ICON;
        let tip = format_tooltip(&self.current_snapshot());
        copy_utf16_fixed(&mut nid.szTip, &tip);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn show_balloon(&self, hwnd: HWND, title: &str, body: &str) {
        let mut nid = self.nid_base(hwnd);
        nid.uFlags = NIF_INFO;
        nid.dwInfoFlags = NIIF_INFO;
        copy_utf16_fixed(&mut nid.szInfoTitle, title);
        copy_utf16_fixed(&mut nid.szInfo, body);
        unsafe {
            Shell_NotifyIconW(NIM_MODIFY, &nid);
        }
    }

    fn remove_icon(&self, hwnd: HWND) {
        let nid = self.nid_base(hwnd);
        unsafe {
            Shell_NotifyIconW(NIM_DELETE, &nid);
        }
    }

    fn queue_balloon(&self, hwnd: HWND, title: String, body: String) {
        if self.closing.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut queue) = self.pending_balloon.lock() {
            if queue.len() >= MAX_PENDING_BALLOONS {
                queue.pop_front();
            }
            queue.push_back(PendingBalloon { title, body });
        }
        if !self.closing.load(Ordering::Acquire) {
            unsafe {
                PostMessageW(hwnd, WM_TRAY_NOTIFY, 0, 0);
            }
        }
    }

    fn open_console(&self, hwnd: HWND) {
        match load_and_validate_config(Some(self.home.root()), self.config_override.as_deref()) {
            Ok((_h, _p, cfg)) => {
                if let Err(err) = cmd_ui(&cfg, false) {
                    self.show_balloon(hwnd, "Reach 管理台", &format!("打开管理台失败: {err}"));
                }
            }
            Err(err) => {
                self.show_balloon(hwnd, "Reach 管理台", &format!("读取配置失败: {err}"));
            }
        }
    }

    fn show_status_summary(&self, hwnd: HWND) {
        let cfg = load_and_validate_config(Some(self.home.root()), self.config_override.as_deref())
            .ok()
            .map(|(_, _, c)| c);
        let snap = probe_tray_snapshot(&self.home, cfg.as_ref());
        if let Ok(mut g) = self.snapshot.lock() {
            *g = snap.clone();
        }
        self.update_tooltip(hwnd);
        let summary = format_status_summary(&snap);
        self.show_balloon(hwnd, "Reach 状态摘要", &summary);
    }

    fn spawn_service_action(&self, hwnd: HWND, subcmd: &'static str, label: &'static str) {
        if self.busy.swap(true, Ordering::AcqRel) {
            return;
        }
        let home = self.home.clone();
        let config_override = self.config_override.clone();
        let snapshot = Arc::clone(&self.snapshot);
        let busy = Arc::clone(&self.busy);
        let closing = Arc::clone(&self.closing);
        let pending_balloon = Arc::clone(&self.pending_balloon);
        let hwnd_raw = hwnd as usize;

        std::thread::spawn(move || {
            let exe = std::env::current_exe();
            let result = exe.map_err(anyhow::Error::from).and_then(|bin| {
                let mut cmd = std::process::Command::new(bin);
                cmd.arg("--home").arg(home.root());
                if let Some(cfg_path) = &config_override {
                    cmd.arg("--config").arg(cfg_path);
                }
                cmd.arg(subcmd).creation_flags(CREATE_NO_WINDOW);
                let out = cmd.output().context("failed to execute reach subcommand")?;
                ensure!(
                    out.status.success(),
                    "{}",
                    String::from_utf8_lossy(&out.stderr).trim()
                );
                Ok(())
            });

            let cfg = load_and_validate_config(Some(home.root()), config_override.as_deref())
                .ok()
                .map(|(_, _, c)| c);
            let snap = probe_tray_snapshot(&home, cfg.as_ref());
            if let Ok(mut g) = snapshot.lock() {
                *g = snap;
            }
            busy.store(false, Ordering::Release);

            let msg = match result {
                Ok(()) => format!("{label}已完成"),
                Err(e) => format!("{label}失败: {e}"),
            };
            if closing.load(Ordering::Acquire) {
                return;
            }
            if let Ok(mut queue) = pending_balloon.lock() {
                if queue.len() >= MAX_PENDING_BALLOONS {
                    queue.pop_front();
                }
                queue.push_back(PendingBalloon {
                    title: "Reach 服务".to_owned(),
                    body: msg,
                });
            }
            if !closing.load(Ordering::Acquire) {
                let target_hwnd = hwnd_raw as HWND;
                unsafe {
                    PostMessageW(target_hwnd, WM_TRAY_REFRESH, 0, 0);
                    PostMessageW(target_hwnd, WM_TRAY_NOTIFY, 0, 0);
                }
            }
        });
    }

    fn open_home_dir(&self, hwnd: HWND) {
        let mut cmd = std::process::Command::new("explorer.exe");
        cmd.arg(self.home.root());
        if let Err(err) = cmd.spawn() {
            self.queue_balloon(
                hwnd,
                "Reach 数据目录".to_owned(),
                format!("无法打开目录: {err}"),
            );
        }
    }

    fn show_context_menu(&self, hwnd: HWND) {
        let snap = self.current_snapshot();
        let state = MenuState::from_snapshot(&snap, self.busy.load(Ordering::Acquire));
        icon_menu::show_popup_menu(hwnd, &state);
    }
}

pub(super) unsafe extern "system" fn wnd_proc(
    hwnd: HWND,
    msg: u32,
    wparam: WPARAM,
    lparam: LPARAM,
) -> LRESULT {
    let ctx_ptr = unsafe { GetWindowLongPtrW(hwnd, GWLP_USERDATA) } as *mut TrayContext;
    if !ctx_ptr.is_null() {
        let ctx = unsafe { &*ctx_ptr };
        if ctx.taskbar_created_msg != 0 && msg == ctx.taskbar_created_msg {
            ctx.add_icon(hwnd);
            return 0;
        }
        match msg {
            WM_TRAY_REFRESH => {
                ctx.update_tooltip(hwnd);
                return 0;
            }
            WM_TRAY_NOTIFY => {
                let items: Vec<PendingBalloon> = ctx
                    .pending_balloon
                    .lock()
                    .ok()
                    .map(|mut q| q.drain(..).collect())
                    .unwrap_or_default();
                for b in items {
                    ctx.show_balloon(hwnd, &b.title, &b.body);
                }
                return 0;
            }
            WM_TRAY_ICON => {
                let event = (lparam as u32) & 0xFFFF;
                if event == WM_LBUTTONDBLCLK {
                    ctx.open_console(hwnd);
                    return 0;
                }
                if event == WM_RBUTTONUP || event == WM_CONTEXTMENU {
                    ctx.show_context_menu(hwnd);
                    return 0;
                }
            }
            WM_COMMAND => {
                let cmd_id = (wparam as u32) & 0xFFFF;
                match cmd_id {
                    IDM_OPEN_CONSOLE => ctx.open_console(hwnd),
                    IDM_STATUS_SUMMARY => ctx.show_status_summary(hwnd),
                    IDM_RESTART => ctx.spawn_service_action(hwnd, "restart", "启动 / 重启服务"),
                    IDM_STOP => ctx.spawn_service_action(hwnd, "down", "停止服务"),
                    IDM_OPEN_HOME => ctx.open_home_dir(hwnd),
                    IDM_EXIT => unsafe {
                        PostMessageW(hwnd, WM_CLOSE, 0, 0);
                    },
                    _ => {}
                }
                return 0;
            }
            WM_CLOSE => {
                ctx.closing.store(true, Ordering::Release);
                ctx.remove_icon(hwnd);
                unsafe {
                    DestroyWindow(hwnd);
                }
                return 0;
            }
            WM_DESTROY => {
                ctx.closing.store(true, Ordering::Release);
                unsafe {
                    SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
                    PostQuitMessage(0);
                }
                return 0;
            }
            _ => {}
        }
    }
    unsafe { DefWindowProcW(hwnd, msg, wparam, lparam) }
}
