//! Platform-specific canonical path keys, prefix matching, root deduplication,
//! executable self-protection paths, and default sensitive mutation hooks.
use std::{
    collections::HashSet,
    path::{Component, Path, PathBuf},
    sync::LazyLock,
};

use super::windows::normalize_windows_path_key;

/// Error message prefix returned when a mutation is blocked by the default sensitive-path hook.
pub const POLICY_HOOK_DENIED_PREFIX: &str = "Sensitive path write blocked by policy hook";

#[derive(Clone, Debug)]
pub(super) struct Prefix {
    pub(super) exact: String,
    pub(super) dir: String,
}

impl Prefix {
    pub(super) fn from_path(path: &Path) -> Self {
        let exact = path_key(path);
        let sep = if cfg!(windows) { '\\' } else { '/' };
        let trimmed = exact.trim_end_matches(['\\', '/']);
        let mut dir = String::with_capacity(trimmed.len() + 1);
        dir.push_str(trimmed);
        dir.push(sep);
        Self { exact, dir }
    }

    #[inline]
    pub(super) fn contains(&self, key: &str) -> bool {
        key == self.exact || key.starts_with(&self.dir)
    }
}

#[cfg(all(unix, not(target_os = "macos")))]
fn encode_unix_path_key(path: &Path) -> String {
    use std::os::unix::ffi::OsStrExt;
    let bytes = path.as_os_str().as_bytes();
    if let Ok(valid) = std::str::from_utf8(bytes) {
        return valid.to_owned();
    }
    let mut out = String::with_capacity(bytes.len() + 8);
    for chunk in bytes.utf8_chunks() {
        out.push_str(chunk.valid());
        for &b in chunk.invalid() {
            use std::fmt::Write;
            let _ = write!(&mut out, "\0{b:02x}");
        }
    }
    out
}

pub(super) fn path_key(path: &Path) -> String {
    if cfg!(windows) {
        normalize_windows_path_key(&path.to_string_lossy())
    } else if cfg!(target_os = "macos") {
        let s = path.to_string_lossy();
        if s.is_ascii() {
            s.to_ascii_lowercase()
        } else {
            s.to_lowercase()
        }
    } else {
        #[cfg(all(unix, not(target_os = "macos")))]
        {
            encode_unix_path_key(path)
        }
        #[cfg(not(all(unix, not(target_os = "macos"))))]
        {
            path.to_string_lossy().into_owned()
        }
    }
}

/// Canonical deduplication key for configured workspace roots (shared by CLI and admin API).
pub fn root_key(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let key = path_key(&canonical);
    if cfg!(windows) {
        let stripped = if let Some(unc) = key.strip_prefix(r"\\?\unc\") {
            format!(r"\\{unc}")
        } else if let Some(rest) = key.strip_prefix(r"\\?\") {
            rest.to_owned()
        } else {
            key
        };
        if stripped.len() > 3 {
            stripped.trim_end_matches('\\').to_owned()
        } else {
            stripped
        }
    } else {
        let trimmed = key.trim_end_matches('/');
        if trimmed.is_empty() {
            "/".to_owned()
        } else {
            trimmed.to_owned()
        }
    }
}

/// Deduplicate workspace roots preserving first-seen order.
pub fn dedupe_roots(roots: Vec<PathBuf>) -> Vec<PathBuf> {
    let mut seen = HashSet::with_capacity(roots.len());
    let mut out = Vec::with_capacity(roots.len());
    for root in roots {
        if seen.insert(root_key(&root)) {
            out.push(root);
        }
    }
    out
}

pub(super) fn exe_denied_paths(exe: PathBuf) -> Vec<PathBuf> {
    let mut list = vec![exe.clone()];
    if let Some(dir) = exe.parent() {
        list.push(dir.join("conpty.dll"));
        list.push(dir.join("x64").join("OpenConsole.exe"));
    }
    list
}

pub(super) static CURRENT_EXE_PATHS: LazyLock<Option<Vec<PathBuf>>> =
    LazyLock::new(|| std::env::current_exe().ok().map(exe_denied_paths));

fn comp_eq(a: &str, b: &str) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        a.eq_ignore_ascii_case(b)
    } else {
        a == b
    }
}

fn comp_starts_with(a: &str, prefix: &str) -> bool {
    if cfg!(any(windows, target_os = "macos")) {
        a.as_bytes()
            .get(..prefix.len())
            .is_some_and(|head| head.eq_ignore_ascii_case(prefix.as_bytes()))
    } else {
        a.starts_with(prefix)
    }
}

/// Detect default-protected sensitive mutation targets (`.git/hooks/*`, `.git/config`,
/// `.git/info/attributes`, `.ssh/id_*`, `.ssh/authorized_keys`, `.ssh/config`).
pub(super) fn sensitive_mutation_rule(path: &Path) -> Option<&'static str> {
    let mut prev2: Option<std::borrow::Cow<'_, str>> = None;
    let mut prev1: Option<std::borrow::Cow<'_, str>> = None;
    for comp in path.components() {
        let Component::Normal(os) = comp else {
            continue;
        };
        let cur = os.to_string_lossy();
        if let Some(p1) = prev1.as_deref() {
            if comp_eq(p1, ".git") {
                if comp_eq(&cur, "hooks") {
                    return Some(".git/hooks/*");
                }
                if comp_eq(&cur, "config") {
                    return Some(".git/config");
                }
            } else if comp_eq(p1, ".ssh") {
                if comp_starts_with(&cur, "id_") {
                    return Some(".ssh/id_*");
                }
                if comp_eq(&cur, "authorized_keys") {
                    return Some(".ssh/authorized_keys");
                }
                if comp_eq(&cur, "config") {
                    return Some(".ssh/config");
                }
            }
            if let Some(p2) = prev2.as_deref()
                && comp_eq(p2, ".git")
                && comp_eq(p1, "info")
                && comp_eq(&cur, "attributes")
            {
                return Some(".git/info/attributes");
            }
        }
        prev2 = prev1;
        prev1 = Some(cur);
    }
    None
}
