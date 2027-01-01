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

/// Inspect up to 64 KiB of a `.git/config` file for embedded credentials or auth tokens.
fn has_sensitive_git_config_tokens(path: &Path) -> bool {
    use std::io::Read as _;
    const MAX_GIT_CONFIG_SCAN: u64 = 64 * 1024;
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    // Fail closed if `.git/config` exceeds 64 KiB so secrets past the scan window cannot slip through.
    if meta.len() > MAX_GIT_CONFIG_SCAN {
        return true;
    }
    let f = match std::fs::File::open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return false,
        // Fail closed when an existing .git/config cannot be opened (e.g. sharing/ACL lock).
        Err(_) => return true,
    };
    let mut buf = Vec::with_capacity((meta.len() as usize).min(MAX_GIT_CONFIG_SCAN as usize));
    if f.take(MAX_GIT_CONFIG_SCAN + 1)
        .read_to_end(&mut buf)
        .is_err()
    {
        return true;
    }
    if (buf.len() as u64) > MAX_GIT_CONFIG_SCAN {
        return true;
    }
    let text = String::from_utf8_lossy(&buf);
    let lower = text.to_ascii_lowercase();
    if lower.contains("extraheader")
        || lower.contains("authorization:")
        || lower.contains("password=")
        || lower.contains("password =")
        || text.contains("ghp_")
        || text.contains("gho_")
        || text.contains("ghu_")
        || text.contains("ghs_")
        || text.contains("ghr_")
        || text.contains("github_pat_")
        || text.contains("sk-")
        || text.contains("npm_")
    {
        return true;
    }
    // Check embedded URL credentials (`https://user:pass@host` or `https://token@host`).
    for scheme in ["https://", "http://"] {
        let mut rest = lower.as_str();
        while let Some(pos) = rest.find(scheme) {
            let after = &rest[pos + scheme.len()..];
            let authority_end = after
                .find(|c: char| c == '/' || c.is_whitespace() || c == '\'' || c == '"')
                .unwrap_or(after.len());
            let authority = &after[..authority_end];
            if let Some(at_pos) = authority.find('@')
                && at_pos > 0
            {
                return true;
            }
            rest = &after[authority_end..];
        }
    }
    false
}

/// Detect sensitive credential/secret files when `protect_sensitive_reads` is enabled.
/// Explicitly allows template files (`.env.example`, `.env.sample`, `.env.template`) and
/// public SSH keys (`id_*.pub`), and permits clean `.git/config` files that embed no tokens.
pub(super) fn sensitive_read_rule(path: &Path) -> Option<&'static str> {
    let base_os = path.file_name()?;
    let base = base_os.to_string_lossy();
    let lower = base.to_ascii_lowercase();

    // 1. `.env` and `.env.*` (except safe template examples).
    if lower == ".env" || lower.starts_with(".env.") {
        if matches!(
            lower.as_str(),
            ".env.example" | ".env.sample" | ".env.template"
        ) {
            return None;
        }
        return Some(".env*");
    }

    // 2. Private SSH keys (allow `.pub` public keys). Also cover any `.ssh/id_*` private key.
    let in_ssh_dir = path
        .parent()
        .and_then(|p| p.file_name())
        .is_some_and(|n| n.to_string_lossy().eq_ignore_ascii_case(".ssh"));
    if !lower.ends_with(".pub")
        && ((in_ssh_dir && lower.starts_with("id_"))
            || lower == "id_rsa"
            || lower == "id_ed25519"
            || lower == "id_ecdsa"
            || lower == "id_dsa"
            || lower.starts_with("id_rsa.")
            || lower.starts_with("id_ed25519.")
            || lower.starts_with("id_ecdsa.")
            || lower.starts_with("id_dsa."))
    {
        return Some("private SSH key");
    }

    // 3. Well-known credential filenames & key/cert extensions.
    if matches!(
        lower.as_str(),
        ".npmrc"
            | ".netrc"
            | ".pypirc"
            | ".pgpass"
            | ".my.cnf"
            | ".htpasswd"
            | ".git-credentials"
            | ".envrc"
            | "secrets.json"
            | "secret.json"
            | "secrets.yaml"
            | "secret.yaml"
            | "secrets.yml"
            | "secret.yml"
            | "secrets.toml"
            | "secret.toml"
            | "secrets.env"
            | "secret.env"
    ) {
        return Some("sensitive credential file");
    }
    if matches!(
        path.extension()
            .and_then(|e| e.to_str())
            .map(|e| e.to_ascii_lowercase())
            .as_deref(),
        Some("pem" | "key" | "p12" | "pfx" | "jks" | "keystore" | "kdbx")
    ) {
        return Some("private key/keystore extension");
    }

    // 4. Sensitive credential directories (`.aws`, `.gnupg`, `.kube`, `.docker/config.json`)
    //    and token-bearing `.git/config`.
    let mut prev1: Option<std::borrow::Cow<'_, str>> = None;
    for comp in path.components() {
        let Component::Normal(os) = comp else {
            continue;
        };
        let cur = os.to_string_lossy();
        if comp_eq(&cur, ".aws") || comp_eq(&cur, ".gnupg") || comp_eq(&cur, ".kube") {
            return Some("sensitive credential directory");
        }
        if let Some(p1) = prev1.as_deref() {
            if comp_eq(p1, ".docker") && comp_eq(&cur, "config.json") {
                return Some(".docker/config.json");
            }
            if comp_eq(p1, ".git")
                && comp_eq(&cur, "config")
                && has_sensitive_git_config_tokens(path)
            {
                return Some("token-bearing .git/config");
            }
        }
        prev1 = Some(cur);
    }

    None
}
