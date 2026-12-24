use super::is_symlink_or_reparse;
#[cfg(windows)]
use super::windows::{
    is_verbatim_path, reject_windows_device_namespace, validate_windows_component,
};
use crate::error::{Code, Failure, Result};
use std::path::{Component, Path, PathBuf};

#[derive(Default)]
struct NormalizeState {
    resolved: PathBuf,
    canonicalized: bool,
    in_missing_suffix: bool,
}

impl NormalizeState {
    fn ensure_canonical(&mut self) -> Result<()> {
        if !self.canonicalized {
            self.resolved = std::fs::canonicalize(&self.resolved)?;
            self.canonicalized = true;
        }
        Ok(())
    }

    fn step_parent_dir(&mut self) -> Result<()> {
        if self.in_missing_suffix {
            return Err(Failure::invalid(
                "Parent directory traversal (`..`) is not allowed in non-existent path suffix",
            ));
        }
        self.ensure_canonical()?;
        if !std::fs::metadata(&self.resolved)?.is_dir() {
            return Err(Failure::invalid(
                "Parent directory traversal through non-directory component",
            ));
        }
        if !self.resolved.pop() {
            return Err(Failure::invalid("Path escapes its root"));
        }
        self.resolved = std::fs::canonicalize(&self.resolved)?;
        Ok(())
    }

    fn step_normal(&mut self, name: &std::ffi::OsStr) -> Result<()> {
        if self.in_missing_suffix {
            self.resolved.push(name);
            return Ok(());
        }
        let candidate = self.resolved.join(name);
        let err = match std::fs::canonicalize(&candidate) {
            Ok(canon) => {
                self.resolved = canon;
                self.canonicalized = true;
                return Ok(());
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => e,
            Err(e) => return Err(e.into()),
        };
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) if is_symlink_or_reparse(&meta) => Err(Failure::new(
                Code::PermissionDenied,
                "Refusing to traverse dangling symlink or reparse point",
                "Use a direct path inside a granted workspace rather than a dangling symlink.",
            )),
            Ok(_) => Err(err.into()),
            Err(sm_err) if sm_err.kind() == std::io::ErrorKind::NotFound => {
                self.ensure_canonical()?;
                self.resolved.push(name);
                self.in_missing_suffix = true;
                Ok(())
            }
            Err(sm_err) => Err(sm_err.into()),
        }
    }
}

pub(crate) fn normalize(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Failure::invalid("Filesystem path must be absolute"));
    }
    #[cfg(windows)]
    reject_windows_device_namespace(path)?;
    #[cfg(windows)]
    let is_verbatim = is_verbatim_path(path);

    let mut has_parent_dir = false;
    for part in path.components() {
        match part {
            Component::ParentDir => has_parent_dir = true,
            Component::Normal(_name) => {
                #[cfg(windows)]
                validate_windows_component(&_name.to_string_lossy(), is_verbatim)?;
            }
            _ => {}
        }
    }
    if !has_parent_dir {
        match std::fs::canonicalize(path) {
            Ok(canon) => return Ok(canon),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
    }

    let mut state = NormalizeState::default();
    for part in path.components() {
        match part {
            Component::Prefix(p) => state.resolved.push(p.as_os_str()),
            Component::RootDir => state.resolved.push(part.as_os_str()),
            Component::CurDir => {}
            Component::ParentDir => state.step_parent_dir()?,
            Component::Normal(name) => state.step_normal(name)?,
        }
    }
    state.ensure_canonical()?;
    Ok(state.resolved)
}
