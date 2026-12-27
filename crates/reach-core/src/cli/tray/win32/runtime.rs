//! Win32 tray lifecycle: single-instance mutex, hidden window loop, poller thread, and exit signal.

use super::super::state::{probe_tray_snapshot, tray_mutex_name, tray_window_title};
use super::{
    POLL_INTERVAL, TRAY_CLASS_NAME, WM_TRAY_REFRESH,
    actions::{TrayContext, wnd_proc},
    icon_menu::create_programmatic_icon,
    wide_null,
};
use crate::cli::{args::load_and_validate_config, serve::open_browser};
use anyhow::{Result, ensure};
use reach_core::ReachHome;
use std::{
    collections::VecDeque,
    path::PathBuf,
    ptr,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::Duration,
};
use windows_sys::Win32::{
    Foundation::{CloseHandle, ERROR_ALREADY_EXISTS, GetLastError, HANDLE, HINSTANCE, HWND},
    System::{LibraryLoader::GetModuleHandleW, Threading::CreateMutexW},
    UI::WindowsAndMessaging::{
        CreateWindowExW, DestroyWindow, DispatchMessageW, FindWindowW, GWLP_USERDATA, GetMessageW,
        IsWindow, MSG, PostMessageW, RegisterClassW, RegisterWindowMessageW, SetWindowLongPtrW,
        TranslateMessage, WM_CLOSE, WNDCLASSW, WS_OVERLAPPED,
    },
};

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
    let hwnd_slot = Arc::new(Mutex::new(Some(hwnd as usize)));
    let worker_handles = Arc::new(Mutex::new(Vec::new()));
    let ctx = Box::new(TrayContext {
        home: home.clone(),
        config_override: config_override.clone(),
        icon: icon_guard.handle,
        taskbar_created_msg,
        hwnd: Arc::clone(&hwnd_slot),
        snapshot: Arc::clone(&snapshot),
        busy: Arc::new(AtomicBool::new(false)),
        status_busy: Arc::new(AtomicBool::new(false)),
        closing: Arc::clone(&closing),
        pending_balloon: Arc::new(Mutex::new(VecDeque::new())),
        worker_handles: Arc::clone(&worker_handles),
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
    let poller_hwnd = Arc::clone(&hwnd_slot);
    let poller = std::thread::spawn(move || {
        while !poller_stop.load(Ordering::Acquire) {
            for _ in 0..200 {
                if poller_stop.load(Ordering::Acquire) {
                    return;
                }
                std::thread::sleep(POLL_INTERVAL / 200);
            }
            let cfg = load_and_validate_config(Some(poller_home.root()), poller_cfg.as_deref())
                .ok()
                .map(|(_, _, c)| c);
            let snap = probe_tray_snapshot(&poller_home, cfg.as_ref());
            if let Ok(mut g) = poller_snap.lock() {
                *g = snap;
            }
            if !poller_stop.load(Ordering::Acquire)
                && let Ok(guard) = poller_hwnd.lock()
                && let Some(raw) = *guard
            {
                unsafe {
                    PostMessageW(raw as HWND, WM_TRAY_REFRESH, 0, 0);
                }
            }
        }
    });

    let mut msg: MSG = unsafe { std::mem::zeroed() };
    loop {
        let ret = unsafe { GetMessageW(&mut msg, ptr::null_mut(), 0, 0) };
        if ret <= 0 {
            break;
        }
        unsafe {
            TranslateMessage(&msg);
            DispatchMessageW(&msg);
        }
    }

    stop_poller.store(true, Ordering::Release);
    if let Ok(mut guard) = hwnd_slot.lock() {
        *guard = None;
    }
    // Wait only a short bounded grace period so in-flight `reach restart`/`down` workers
    // cannot keep the tray `reach.exe` alive for 10+ seconds and block `reach upgrade` rename.
    // All background threads only hold owned clones and `Arc`s (never `ctx_raw`), so detaching
    // slow workers on process exit is safe.
    let mut handles = vec![poller];
    if let Ok(mut workers) = worker_handles.lock() {
        handles.extend(workers.drain(..));
    }
    join_handles_bounded(handles, Duration::from_millis(500));
    // Clear GWLP_USERDATA and DestroyWindow BEFORE freeing ctx_raw only if hwnd is still live.
    unsafe {
        if IsWindow(hwnd) != 0 {
            SetWindowLongPtrW(hwnd, GWLP_USERDATA, 0);
            DestroyWindow(hwnd);
        }
        let _ = Box::from_raw(ctx_raw);
    }
    let _ = open_browser; // ensure unused warning cannot trigger if refactored
    Ok(())
}

fn join_handles_bounded(mut handles: Vec<std::thread::JoinHandle<()>>, timeout: Duration) {
    let deadline = std::time::Instant::now() + timeout;
    loop {
        let mut remaining = Vec::new();
        for handle in handles {
            if handle.is_finished() {
                let _ = handle.join();
            } else {
                remaining.push(handle);
            }
        }
        if remaining.is_empty() || std::time::Instant::now() >= deadline {
            break;
        }
        handles = remaining;
        std::thread::sleep(Duration::from_millis(20));
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn join_handles_bounded_detaches_slow_workers_within_timeout() {
        let fast = std::thread::spawn(|| {});
        let slow = std::thread::spawn(|| {
            std::thread::sleep(Duration::from_secs(3));
        });
        let start = std::time::Instant::now();
        join_handles_bounded(vec![fast, slow], Duration::from_millis(120));
        let elapsed = start.elapsed();
        assert!(
            elapsed < Duration::from_secs(1),
            "bounded join must not wait for 3s worker, elapsed={elapsed:?}"
        );
    }
}
