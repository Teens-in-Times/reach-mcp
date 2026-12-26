//! Programmatic Win32 tray icon construction and native popup context menu rendering.

use super::super::state::{
    IDM_EXIT, IDM_OPEN_CONSOLE, IDM_OPEN_HOME, IDM_RESTART, IDM_STATUS_SUMMARY, IDM_STOP, MenuState,
};
use super::wide_null;
use std::ptr;
use windows_sys::Win32::{
    Foundation::{HWND, POINT},
    Graphics::Gdi::{
        BI_RGB, BITMAPINFO, BITMAPINFOHEADER, CreateBitmap, CreateDIBSection, DIB_RGB_COLORS,
        DeleteObject, HBITMAP,
    },
    UI::WindowsAndMessaging::{
        AppendMenuW, CreateIconIndirect, CreatePopupMenu, DestroyIcon, DestroyMenu, GetCursorPos,
        HICON, ICONINFO, IDI_APPLICATION, LoadIconW, MF_GRAYED, MF_SEPARATOR, MF_STRING,
        PostMessageW, SetForegroundWindow, SetMenuDefaultItem, TPM_BOTTOMALIGN, TPM_LEFTALIGN,
        TPM_RIGHTBUTTON, TrackPopupMenu, WM_NULL,
    },
};

pub(super) struct IconGuard {
    pub(super) handle: HICON,
    pub(super) owned: bool,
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
pub(super) fn create_programmatic_icon() -> IconGuard {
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

/// Render and track the native Win32 popup context menu at the current cursor position.
pub(super) fn show_popup_menu(hwnd: HWND, state: &MenuState) {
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
