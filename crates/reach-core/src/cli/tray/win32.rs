//! Native Win32 system tray implementation using `windows-sys 0.61` (zero external GUI crates).
#![cfg(windows)]

use super::state::{
    IDM_EXIT, IDM_OPEN_CONSOLE, IDM_OPEN_HOME, IDM_RESTART, IDM_STATUS_SUMMARY, IDM_STOP,
    MenuState, TraySnapshot, format_status_summary, format_tooltip, probe_tray_snapshot,
    tray_mutex_name, tray_window_title,
};
use crate::cli::{args::load_and_validate_config, serve::open_browser, status::cmd_ui};
use anyhow::{Context, Result, ensure};
use reach_core::ReachHome;
use std::{
    collections::VecDeque,
    ffi::OsStr,
    os::windows::{ffi::OsStrExt, process::CommandExt},
    path::PathBuf,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{
        CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HINSTANCE, HWND, LPARAM, LRESULT,
        POINT, WPARAM,
    },
    Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
        DeleteObject, HBITMAP,
    },
    System::{LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
    UI::{
        Shell::{
            NIF_ICON, NIF_INFO, NIF_MESSAGE, NIF_TIP, NIIF_INFO, NIM_ADD, NIM_DELETE, NIM_MODIFY,
            NOTIFYICONDATAW, Shell_NotifyIconW,
        },
        WindowsAndMessaging::{
            AppendMenuW, CreateIconIndirect, CreatePopupMenu, CreateWindowExW, DefWindowProcW,
            DestroyIcon, DestroyMenu, DestroyWindow, DispatchMessageW, FindWindowW, GWLP_USERDATA,
            GetCursorPos, GetMessageW, GetWindowLongPtrW, HICON, ICONINFO, IDI_APPLICATION,
            LoadIconW, MF_GRAYED, MF_SEPARATOR, MF_STRING, MSG, PostMessageW, PostQuitMessage,
            RegisterClassW, RegisterWindowMessageW, SetForegroundWindow, SetMenuDefaultItem,
            SetWindowLongPtrW, TPM_BOTTOMALIGN, TPM_LEFTALIGN, TPM_RIGHTBUTTON, TrackPopupMenu,
            TranslateMessage, WM_APP, WM_CLOSE, WM_COMMAND, WM_CONTEXTMENU, WM_DESTROY,
            WM_LBUTTONDBLCLK, WM_NULL, WM_RBUTTONUP, WNDCLASSW, WS_OVERLAPPED,
        },
    },
};

const CREATE_NO_WINDOW: u32 = 0x0800_0000;
const TRAY_ICON_ID: u32 = 1;
const WM_TRAY_REFRESH: u32 = WM_APP + 1;
const WM_TRAY_ICON: u32 = WM_APP + 2;
const WM_TRAY_NOTIFY: u32 = WM_APP + 3;
const TRAY_CLASS_NAME: &str = "ReachTrayWindowClass";
const POLL_INTERVAL: Duration = Duration::from_secs(10);

fn wide_null(s: &str) -> Vec<u16> {
    OsStr::new(s).encode_wide().chain(Some(0)).collect()
}

use super::state::copy_utf16_fixed;

struct MutexGuard(HANDLE);

impl Drop for MutexGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }
}

struct IconGuard {
    handle: HICON,
    owned: bool,
}

impl Drop for IconGuard {
    fn drop(&mut self) {
        if self.owned && !self.handle.is_null() {
            unsafe {
                DestroyIcon(self.handle);
            }
        }
    }
}

/// Build a crisp 16x16 BGRA programmatic Reach badge icon in memory (zero `.ico` dependency).
fn create_programmatic_icon() -> IconGuard {
    const SIZE: usize = 16;
    const R_GLYPH: [&str; 16] = [
        "................",
        "..############..",
        ".##############.",
        ".##############.",
        ".###.......####.",
        ".###..####..###.",
        ".###..#..#..###.",
        ".###..####..###.",
        ".###..#.#...###.",
        ".###..#..#..###.",
        ".###..#...#.###.",
        ".###.......####.",
        ".##############.",
        ".##############.",
        "..############..",
        "................",
    ];
    let mut bmi: BITMAPINFO = unsafe { std::mem::zeroed() };
    bmi.bmiHeader = BITMAPINFOHEADER {
        biSize: std::mem::size_of::<BITMAPINFOHEADER>() as u32,
        biWidth: SIZE as i32,
        biHeight: -(SIZE as i32), // top-down DIB
        biPlanes: 1,
        biBitCount: 32,
        biCompression: BI_RGB,
        biSizeImage: 0,
        biXPelsPerMeter: 0,
        biYPelsPerMeter: 0,
        biClrUsed: 0,
        biClrImportant: 0,
    };

    let mut bits_ptr: *mut std::ffi::c_void = ptr::null_mut();
    let hbm_color: HBITMAP = unsafe {
        CreateDIBSection(
            ptr::null_mut(),
            &bmi,
            DIB_RGB_COLORS,
            &mut bits_ptr,
            ptr::null_mut(),
            0,
        )
    };
    if !hbm_color.is_null() && !bits_ptr.is_null() {
        let pixels = unsafe { std::slice::from_raw_parts_mut(bits_ptr as *mut u32, SIZE * SIZE) };
        // Reach emerald #24684f in BGRA: B=0x4f, G=0x68, R=0x24, A=0xff
        const BG_EMERALD: u32 = 0xFF24_684F;
        const FG_WHITE: u32 = 0xFFFF_FFFF;
        const TRANSPARENT: u32 = 0x0000_0000;
        for (y, row) in R_GLYPH.iter().enumerate() {
            for (x, ch) in row.bytes().enumerate() {
                let px = match ch {
                    b'#' => BG_EMERALD,
                    b'.' if (1..15).contains(&x) && (1..15).contains(&y) => FG_WHITE,
                    _ => TRANSPARENT,
                };
                pixels[y * SIZE + x] = px;
            }
        }
        let mask_bytes = [0u8; SIZE * 4];
        let hbm_mask =
            unsafe { CreateBitmap(SIZE as i32, SIZE as i32, 1, 1, mask_bytes.as_ptr().cast()) };
        let icon = if !hbm_mask.is_null() {
            let info = ICONINFO {
                fIcon: 1,
                xHotspot: 0,
                yHotspot: 0,
                hbmMask: hbm_mask,
                hbmColor: hbm_color,
            };
            let h = unsafe { CreateIconIndirect(&info) };
            unsafe {
                DeleteObject(hbm_mask);
            }
            h
        } else {
            ptr::null_mut()
        };
        unsafe {
            DeleteObject(hbm_color);
        }
        if !icon.is_null() {
            return IconGuard {
                handle: icon,
                owned: true,
            };
        }
    }
    let fallback = unsafe { LoadIconW(ptr::null_mut(), IDI_APPLICATION) };
    IconGuard {
        handle: fallback,
        owned: false,
    }
}

struct PendingBalloon {
    title: String,
    body: String,
}

const MAX_PENDING_BALLOONS: usize = 8;

struct TrayContext {
    home: ReachHome,
    config_override: Option<PathBuf>,
    icon: HICON,
    taskbar_created_msg: u32,
    snapshot: Arc<Mutex<TraySnapshot>>,
    busy: Arc<AtomicBool>,
    closing: Arc<AtomicBool>,
    pending_balloon: Arc<Mutex<VecDeque<PendingBalloon>>>,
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

    fn add_icon(&self, hwnd: HWND) {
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
        unsafe {
            let menu = CreatePopupMenu();
            if menu.is_null() {
                return;
            }
            let open_flags = if state.open_console_enabled {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            };
            let restart_flags = if state.restart_enabled {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            };
            let stop_flags = if state.stop_enabled {
                MF_STRING
            } else {
                MF_STRING | MF_GRAYED
            };

            let w_open = wide_null("打开管理台");
            let w_status = wide_null("状态摘要");
            let w_restart = wide_null("启动 / 重启服务");
            let w_stop = wide_null("停止服务");
            let w_dir = wide_null("打开数据目录");
            let w_exit = wide_null("退出托盘");

            AppendMenuW(menu, open_flags, IDM_OPEN_CONSOLE as usize, w_open.as_ptr());
            AppendMenuW(
                menu,
                MF_STRING,
                IDM_STATUS_SUMMARY as usize,
                w_status.as_ptr(),
            );
            AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
            AppendMenuW(
                menu,
                restart_flags,
                IDM_RESTART as usize,
                w_restart.as_ptr(),
            );
            AppendMenuW(menu, stop_flags, IDM_STOP as usize, w_stop.as_ptr());
            AppendMenuW(menu, MF_STRING, IDM_OPEN_HOME as usize, w_dir.as_ptr());
            AppendMenuW(menu, MF_SEPARATOR, 0, ptr::null());
            AppendMenuW(menu, MF_STRING, IDM_EXIT as usize, w_exit.as_ptr());
            SetMenuDefaultItem(menu, IDM_OPEN_CONSOLE, 0);

            let mut pt = POINT { x: 0, y: 0 };
            GetCursorPos(&mut pt);
            SetForegroundWindow(hwnd);
            TrackPopupMenu(
                menu,
                TPM_RIGHTBUTTON | TPM_BOTTOMALIGN | TPM_LEFTALIGN,
                pt.x,
                pt.y,
                0,
                hwnd,
                ptr::null(),
            );
            PostMessageW(hwnd, WM_NULL, 0, 0);
            DestroyMenu(menu);
        }
    }
}

unsafe extern "system" fn wnd_proc(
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

/// Signal any running Reach tray instance for `home` to close cleanly.
pub(crate) fn signal_tray_exit_windows(home: &ReachHome) {
    let class_w = wide_null(TRAY_CLASS_NAME);
    let title_w = wide_null(&tray_window_title(home.root()));
    let hwnd = unsafe { FindWindowW(class_w.as_ptr(), title_w.as_ptr()) };
    if hwnd.is_null() {
        return;
    }
    unsafe {
        PostMessageW(hwnd, WM_CLOSE, 0, 0);
    }
    let deadline = std::time::Instant::now() + Duration::from_secs(2);
    while std::time::Instant::now() < deadline {
        if unsafe { FindWindowW(class_w.as_ptr(), title_w.as_ptr()) }.is_null() {
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
}

pub(crate) fn run_tray_foreground(
    home: &ReachHome,
    config_override: Option<PathBuf>,
) -> Result<()> {
    let mutex_name = wide_null(&tray_mutex_name(home.root()));
    let mutex_handle = unsafe { CreateMutexW(ptr::null(), 0, mutex_name.as_ptr()) };
    ensure!(
        !mutex_handle.is_null(),
        "CreateMutexW failed for Reach tray"
    );
    let _mutex_guard = MutexGuard(mutex_handle);
    if unsafe { GetLastError() } == ERROR_ALREADY_EXISTS {
        println!(
            "Reach system tray is already running for {}.",
            home.root().display()
        );
        return Ok(());
    }

    let hinstance: HINSTANCE = unsafe { GetModuleHandleW(ptr::null()) };
    let class_w = wide_null(TRAY_CLASS_NAME);
    let wc = WNDCLASSW {
        style: 0,
        lpfnWndProc: Some(wnd_proc),
        cbClsExtra: 0,
        cbWndExtra: 0,
        hInstance: hinstance,
        hIcon: ptr::null_mut(),
        hCursor: ptr::null_mut(),
        hbrBackground: ptr::null_mut(),
        lpszMenuName: ptr::null(),
        lpszClassName: class_w.as_ptr(),
    };
    unsafe {
        RegisterClassW(&wc);
    }

    let title_w = wide_null(&tray_window_title(home.root()));
    // Top-level hidden WS_OVERLAPPED window (not HWND_MESSAGE) so explorer TaskbarCreated broadcasts arrive.
    let hwnd = unsafe {
        CreateWindowExW(
            0,
            class_w.as_ptr(),
            title_w.as_ptr(),
            WS_OVERLAPPED,
            0,
            0,
            0,
            0,
            ptr::null_mut(),
            ptr::null_mut(),
            hinstance,
            ptr::null(),
        )
    };
    ensure!(!hwnd.is_null(), "CreateWindowExW failed for Reach tray");

    let icon_guard = create_programmatic_icon();
    let initial_cfg = load_and_validate_config(Some(home.root()), config_override.as_deref())
        .ok()
        .map(|(_, _, c)| c);
    let initial_snap = probe_tray_snapshot(home, initial_cfg.as_ref());
    let taskbar_msg_name = wide_null("TaskbarCreated");
    let taskbar_created_msg = unsafe { RegisterWindowMessageW(taskbar_msg_name.as_ptr()) };

    let snapshot = Arc::new(Mutex::new(initial_snap));
    let closing = Arc::new(AtomicBool::new(false));
    let ctx = Box::new(TrayContext {
        home: home.clone(),
        config_override: config_override.clone(),
        icon: icon_guard.handle,
        taskbar_created_msg,
        snapshot: Arc::clone(&snapshot),
        busy: Arc::new(AtomicBool::new(false)),
        closing: Arc::clone(&closing),
        pending_balloon: Arc::new(Mutex::new(VecDeque::new())),
    });
    let ctx_raw = Box::into_raw(ctx);
    unsafe {
        SetWindowLongPtrW(hwnd, GWLP_USERDATA, ctx_raw as isize);
        (*ctx_raw).add_icon(hwnd);
    }

    let stop_poller = Arc::clone(&closing);
    let poller_stop = Arc::clone(&stop_poller);
    let poller_home = home.clone();
    let poller_cfg = config_override;
    let poller_snap = Arc::clone(&snapshot);
    let hwnd_raw = hwnd as usize;
    let poller = std::thread::spawn(move || {
        while !poller_stop.load(Ordering::Acquire) {
            for _ in 0..40 {
                if poller_stop.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(POLL_INTERVAL / 40);
            }
            let cfg = load_and_validate_config(Some(poller_home.root()), poller_cfg.as_deref())
                .ok()
                .map(|(_, _, c)| c);
            let snap = probe_tray_snapshot(&poller_home, cfg.as_ref());
            if let Ok(mut g) = poller_snap.lock() {
                *g = snap;
            }
            if !poller_stop.load(Ordering::Acquire) {
                unsafe {
                    PostMessageW(hwnd_raw as HWND, WM_TRAY_REFRESH, 0, 0);
                }
            }
        }
    });

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    while unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) } > 0 {
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    stop_poller.store(true, Ordering::Release);
    let _ = poller.join();
    unsafe {
        let _ = Box::from_raw(ctx_raw);
    }
    let _ = open_browser; // ensure unused warning cannot trigger if refactored
    Ok(())
}
