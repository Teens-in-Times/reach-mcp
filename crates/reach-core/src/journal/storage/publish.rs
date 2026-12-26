use super::{
    MAX_MANIFEST_BYTES, Manifest,
    io::{StreamWrite, write_json_line_capped},
    manifest_path,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
};
use std::{
    fs::{self, File, OpenOptions},
    path::{Path, PathBuf},
};

pub(super) struct CleanupGuard(pub(super) Option<PathBuf>);
impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub(in crate::journal) fn persist_manifest_dir(
    root: &Path,
    m: &Manifest,
    strict: bool,
) -> Result<u64> {
    let dir = root.join(m.task_id.to_string());
    let (tmp, mut f) = changes::create_temp_file(&dir)?;
    let mut tmp_guard = CleanupGuard(Some(tmp.clone()));
    let len = match write_json_line_capped(&mut f, m, MAX_MANIFEST_BYTES)? {
        StreamWrite::Ok(len) => len,
        StreamWrite::LimitExceeded => {
            drop(f);
            return Err(Failure::new(
                Code::InvalidState,
                "Recovery manifest exceeds size limit",
                "Inspect the returned per-file receipt before repeating any action.",
            ));
        }
    };
    if strict {
        f.sync_all()?;
    }
    drop(f);
    let target = manifest_path(root, m.task_id);
    #[cfg(windows)]
    let move_res = changes::atomic_replace_existing(&target, &tmp, strict);
    #[cfg(not(windows))]
    let move_res = fs::rename(&tmp, &target);
    if let Err(e) = move_res {
        return Err(e.into());
    }
    tmp_guard.0 = None;
    #[cfg(not(windows))]
    if strict {
        File::open(&dir)?.sync_all()?;
    }
    Ok(len)
}

#[cfg(unix)]
fn is_hard_link_unsupported(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    let Some(code) = e.raw_os_error() else {
        return false;
    };
    // EPERM (1), EXDEV (18), EMLINK (31) are identical across Linux/macOS/BSDs.
    if matches!(code, 1 | 18 | 31) {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        code == 95
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        matches!(code, 45 | 102)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        false
    }
}

pub(super) fn publish_flat_manifest(
    #[cfg_attr(windows, allow(unused_variables))] root: &Path,
    tmp: &Path,
    tmp_guard: &mut CleanupGuard,
    path: &Path,
    strict: bool,
) -> Result<File> {
    #[cfg(unix)]
    {
        match fs::hard_link(tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(tmp);
                tmp_guard.0 = None;
            }
            Err(e) if is_hard_link_unsupported(&e) => {
                if path.exists() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("journal manifest already exists: {}", path.display()),
                    )
                    .into());
                }
                fs::rename(tmp, path)?;
                tmp_guard.0 = None;
            }
            Err(e) => return Err(e.into()),
        }
    }
    #[cfg(windows)]
    {
        if path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("journal manifest already exists: {}", path.display()),
            )
            .into());
        }
        match fs::hard_link(tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(tmp);
                tmp_guard.0 = None;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e.into()),
            Err(_) => {
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    MOVEFILE_WRITE_THROUGH, MoveFileExW,
                };
                let mut dst: Vec<u16> = path.as_os_str().encode_wide().collect();
                dst.push(0);
                let mut src: Vec<u16> = tmp.as_os_str().encode_wide().collect();
                src.push(0);
                // Omit MOVEFILE_REPLACE_EXISTING so an existing manifest can never be clobbered.
                let flags = if strict { MOVEFILE_WRITE_THROUGH } else { 0 };
                let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), flags) };
                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    // ERROR_FILE_EXISTS (80) / ERROR_ALREADY_EXISTS (183)
                    if matches!(err.raw_os_error(), Some(80) | Some(183)) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            format!("journal manifest already exists: {}", path.display()),
                        )
                        .into());
                    }
                    return Err(err.into());
                }
                tmp_guard.0 = None;
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        if path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("journal manifest already exists: {}", path.display()),
            )
            .into());
        }
        fs::rename(tmp, path)?;
        tmp_guard.0 = None;
    }
    let mut path_guard = CleanupGuard(Some(path.to_path_buf()));
    #[cfg(not(windows))]
    if strict {
        File::open(root)?.sync_all()?;
    }
    let append_handle = OpenOptions::new().append(true).open(path)?;
    path_guard.0 = None;
    Ok(append_handle)
}
