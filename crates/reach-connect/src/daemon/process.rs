//! Cross-platform process ownership verification and signal/termination helpers
//! for `reach-connect stop` and `reach-connect status`.

#[cfg(all(not(windows), not(target_os = "linux")))]
use anyhow::Context;
use anyhow::Result;
#[cfg(target_os = "linux")]
use std::fs;
#[cfg(not(windows))]
use std::path::Path;
#[cfg(not(target_os = "linux"))]
use std::process::Command;

#[cfg(windows)]
const CREATE_NO_WINDOW: u32 = 0x0800_0000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum ProcessOwnership {
    NotRunning,
    Owned,
    OtherProgram,
}

#[cfg(windows)]
pub(super) fn windows_system32_cmd(name: &str) -> Command {
    use std::{os::windows::process::CommandExt as _, path::PathBuf};
    let root = std::env::var_os("SystemRoot")
        .or_else(|| std::env::var_os("WINDIR"))
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let mut cmd = Command::new(root.join("System32").join(name));
    cmd.creation_flags(CREATE_NO_WINDOW);
    cmd
}

#[cfg(windows)]
struct HandleGuard(windows_sys::Win32::Foundation::HANDLE);

#[cfg(windows)]
impl Drop for HandleGuard {
    fn drop(&mut self) {
        if !self.0.is_null() {
            unsafe {
                windows_sys::Win32::Foundation::CloseHandle(self.0);
            }
        }
    }
}

#[cfg(windows)]
pub(super) fn is_windows_process_running(pid: u32) -> bool {
    use windows_sys::Win32::{
        Foundation::WAIT_TIMEOUT,
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    };
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return false;
    }
    let handle = HandleGuard(raw);
    unsafe { WaitForSingleObject(handle.0, 0) == WAIT_TIMEOUT }
}

#[cfg(windows)]
fn query_windows_process_image_name(
    handle: windows_sys::Win32::Foundation::HANDLE,
) -> Option<std::path::PathBuf> {
    use std::{ffi::OsString, os::windows::ffi::OsStringExt as _, path::PathBuf};
    use windows_sys::Win32::System::Threading::QueryFullProcessImageNameW;

    const ERROR_INSUFFICIENT_BUFFER: i32 = 122;
    let mut cap: usize = 512;
    loop {
        let mut buf = vec![0u16; cap];
        let Ok(mut len) = u32::try_from(buf.len()) else {
            return None;
        };
        let ok = unsafe { QueryFullProcessImageNameW(handle, 0, buf.as_mut_ptr(), &mut len) };
        if ok != 0 {
            let slice = &buf[..usize::try_from(len).unwrap_or(0)];
            return Some(PathBuf::from(OsString::from_wide(slice)));
        }
        let err = std::io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_INSUFFICIENT_BUFFER) && cap < 32_768 {
            cap = (cap * 2).min(32_768);
            continue;
        }
        return None;
    }
}

#[cfg(windows)]
pub(super) fn check_process_ownership(pid: u32) -> Result<ProcessOwnership> {
    use windows_sys::Win32::{
        Foundation::WAIT_TIMEOUT,
        System::Threading::{
            OpenProcess, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_SYNCHRONIZE,
            WaitForSingleObject,
        },
    };
    let raw = unsafe {
        OpenProcess(
            PROCESS_QUERY_LIMITED_INFORMATION | PROCESS_SYNCHRONIZE,
            0,
            pid,
        )
    };
    if raw.is_null() {
        return Ok(ProcessOwnership::NotRunning);
    }
    let handle = HandleGuard(raw);
    if unsafe { WaitForSingleObject(handle.0, 0) } != WAIT_TIMEOUT {
        return Ok(ProcessOwnership::NotRunning);
    }
    let Some(image_path) = query_windows_process_image_name(handle.0) else {
        return Ok(ProcessOwnership::OtherProgram);
    };
    let actual_name = image_path
        .file_name()
        .map(|n| n.to_string_lossy().to_ascii_lowercase())
        .unwrap_or_default();
    let expected_name = std::env::current_exe()
        .ok()
        .and_then(|p| {
            p.file_name()
                .map(|n| n.to_string_lossy().to_ascii_lowercase())
        })
        .unwrap_or_else(|| "reach-connect.exe".to_owned());
    if actual_name == expected_name || actual_name == "reach-connect.exe" {
        Ok(ProcessOwnership::Owned)
    } else {
        Ok(ProcessOwnership::OtherProgram)
    }
}

#[cfg(not(windows))]
pub(super) const SIGHUP: std::ffi::c_int = 1;
#[cfg(not(windows))]
pub(super) const SIGTERM: std::ffi::c_int = 15;
#[cfg(not(windows))]
pub(super) const SIGKILL: std::ffi::c_int = 9;

#[cfg(not(windows))]
unsafe extern "C" {
    fn kill(pid: std::ffi::c_int, sig: std::ffi::c_int) -> std::ffi::c_int;
}

#[cfg(not(windows))]
pub(super) fn send_unix_signal(pid: u32, sig: std::ffi::c_int) -> std::io::Result<()> {
    let raw_pid = std::ffi::c_int::try_from(pid)
        .map_err(|_| std::io::Error::new(std::io::ErrorKind::InvalidInput, "PID out of range"))?;
    if raw_pid <= 0 {
        return Err(std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "PID must be positive",
        ));
    }
    // SAFETY: `raw_pid > 0` targets a single process (never 0 or negative process group).
    let rc = unsafe { kill(raw_pid, sig) };
    if rc == 0 {
        Ok(())
    } else {
        Err(std::io::Error::last_os_error())
    }
}

#[cfg(not(windows))]
pub(super) fn is_unix_pid_alive(pid: u32) -> bool {
    const EPERM: i32 = 1;
    match send_unix_signal(pid, 0) {
        Ok(()) => true,
        Err(err) => err.raw_os_error() == Some(EPERM),
    }
}

#[cfg(not(windows))]
pub(super) fn check_process_ownership(pid: u32) -> Result<ProcessOwnership> {
    let expected_name = std::env::current_exe()
        .ok()
        .and_then(|p| p.file_name().map(|n| n.to_string_lossy().into_owned()))
        .unwrap_or_else(|| "reach-connect".to_owned());

    // Fast path on Linux: inspect /proc/{pid} without spawning `ps`.
    // Treat zombie processes ('Z' in /proc/{pid}/stat) as NotRunning, and treat /proc/{pid}/exe
    // as authoritative whenever readable (preventing arg0/comm spoofing).
    #[cfg(target_os = "linux")]
    {
        if !is_unix_pid_alive(pid) {
            return Ok(ProcessOwnership::NotRunning);
        }
        if let Ok(stat) = fs::read_to_string(format!("/proc/{pid}/stat"))
            && let Some(after_comm) = stat.rfind(')').and_then(|idx| stat.get(idx + 1..))
            && after_comm.trim_start().starts_with('Z')
        {
            return Ok(ProcessOwnership::NotRunning);
        }
        if let Ok(exe_path) = fs::read_link(format!("/proc/{pid}/exe")) {
            let raw_name = exe_path
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            let exe_name = raw_name.strip_suffix(" (deleted)").unwrap_or(&raw_name);
            return if exe_name == expected_name || exe_name == "reach-connect" {
                Ok(ProcessOwnership::Owned)
            } else {
                Ok(ProcessOwnership::OtherProgram)
            };
        }
        {
            use std::os::unix::fs::MetadataExt as _;
            if let (Ok(self_meta), Ok(target_meta)) = (
                fs::metadata("/proc/self"),
                fs::metadata(format!("/proc/{pid}")),
            ) && self_meta.uid() != target_meta.uid()
            {
                return Ok(ProcessOwnership::OtherProgram);
            }
        }
        let comm = fs::read_to_string(format!("/proc/{pid}/comm")).ok();
        let cmdline = fs::read(format!("/proc/{pid}/cmdline")).ok();
        if comm.is_none() && cmdline.is_none() && !is_unix_pid_alive(pid) {
            return Ok(ProcessOwnership::NotRunning);
        }
        let comm_ok = comm.is_some_and(|raw| {
            let name = raw.trim();
            name == expected_name || name == "reach-connect"
        });
        let cmdline_ok = cmdline.is_some_and(|raw| {
            let first = raw.split(|&b| b == 0).next().unwrap_or_default();
            let arg0 = String::from_utf8_lossy(first);
            let exe = Path::new(arg0.as_ref())
                .file_name()
                .map(|n| n.to_string_lossy().into_owned())
                .unwrap_or_default();
            exe == expected_name || exe == "reach-connect"
        });
        if comm_ok || cmdline_ok {
            Ok(ProcessOwnership::Owned)
        } else {
            Ok(ProcessOwnership::OtherProgram)
        }
    }

    #[cfg(not(target_os = "linux"))]
    {
        let ps_out = Command::new("ps")
            .args(["-p", &pid.to_string(), "-o", "comm="])
            .output()
            .context("failed to query running process via ps")?;
        let comm = String::from_utf8_lossy(&ps_out.stdout).trim().to_owned();
        if comm.is_empty() {
            return Ok(ProcessOwnership::NotRunning);
        }
        let base = Path::new(&comm)
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_else(|| comm.clone());
        if base == expected_name || base == "reach-connect" {
            Ok(ProcessOwnership::Owned)
        } else {
            Ok(ProcessOwnership::OtherProgram)
        }
    }
}

pub fn is_connect_process_alive(pid: u32) -> bool {
    matches!(check_process_ownership(pid), Ok(ProcessOwnership::Owned))
}
