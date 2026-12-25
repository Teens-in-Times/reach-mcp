mod normalize;
mod windows;

use crate::error::{Code, Failure, Result};
use std::{
    collections::{HashMap, HashSet},
    path::{Component, Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};

pub(crate) use windows::is_symlink_or_reparse;
use windows::normalize_windows_path_key;
#[cfg(windows)]
use windows::{is_verbatim_path, reject_windows_device_namespace, validate_windows_component};

#[derive(Clone, Debug)]
struct Prefix {
    exact: String,
    dir: String,
}
impl Prefix {
    fn from_path(path: &Path) -> Self {
        let exact = path_key(path);
        let sep = if cfg!(windows) { '\\' } else { '/' };
        let trimmed = exact.trim_end_matches(['\\', '/']);
        let mut dir = String::with_capacity(trimmed.len() + 1);
        dir.push_str(trimmed);
        dir.push(sep);
        Self { exact, dir }
    }
    #[inline]
    fn contains(&self, key: &str) -> bool {
        key == self.exact || key.starts_with(&self.dir)
    }
}

pub const POLICY_HOOK_DENIED_PREFIX: &str = "Sensitive path write blocked by policy hook";

#[derive(Clone)]
pub struct Policy {
    path_mode: crate::types::PathMode,
    roots: Arc<Vec<Prefix>>,
    display_roots: Arc<Vec<PathBuf>>,
    denied: Arc<Vec<Prefix>>,
    protect_sensitive_paths: bool,
}

pub use crate::util::clean_path;

pub(crate) use normalize::normalize;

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

fn path_key(path: &Path) -> String {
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

fn exe_denied_paths(exe: PathBuf) -> Vec<PathBuf> {
    let mut list = vec![exe.clone()];
    if let Some(dir) = exe.parent() {
        list.push(dir.join("conpty.dll"));
        list.push(dir.join("x64").join("OpenConsole.exe"));
    }
    list
}

static CURRENT_EXE_PATHS: LazyLock<Option<Vec<PathBuf>>> =
    LazyLock::new(|| std::env::current_exe().ok().map(exe_denied_paths));

type PolicyCacheKey = (crate::types::PathMode, Vec<PathBuf>, Vec<PathBuf>);
type CachedPolicy = (Arc<Vec<Prefix>>, Arc<Vec<PathBuf>>, Arc<Vec<Prefix>>);

/// Pre-normalized, immutable denied-path set + bounded per-credential policy cache owned by a `Hand`.
#[derive(Clone)]
pub struct BasePolicy {
    denied: Arc<Vec<Prefix>>,
    root_cache: Arc<Mutex<HashMap<PolicyCacheKey, CachedPolicy>>>,
    protect_sensitive_paths: bool,
}
impl BasePolicy {
    pub fn new(config: &crate::Config) -> Result<Self> {
        let mut denied = vec![
            config.auth_file.clone(),
            crate::auth::lock_path_for(&config.auth_file),
            config.state_dir.clone(),
        ];
        if !config.home_dir.as_os_str().is_empty() {
            denied.push(config.home_dir.clone());
            denied.push(config.home_dir.join("config.json"));
        }
        if !config.tickets_file.as_os_str().is_empty() {
            denied.push(config.tickets_file.clone());
            denied.push(crate::auth::lock_path_for(&config.tickets_file));
        }
        if let Some(exe_paths) = CURRENT_EXE_PATHS.as_ref() {
            denied.extend(exe_paths.iter().cloned());
        } else {
            denied.extend(exe_denied_paths(std::env::current_exe()?));
        }
        denied.extend(config.protected_paths.iter().cloned());
        let prefixes = Arc::new(
            denied
                .iter()
                .map(|p| normalize(p).map(|n| Prefix::from_path(&n)))
                .collect::<Result<Vec<_>>>()?,
        );
        Ok(Self {
            denied: prefixes,
            root_cache: Arc::new(Mutex::new(HashMap::new())),
            protect_sensitive_paths: config.advanced.protect_sensitive_paths,
        })
    }

    pub fn invalidate_roots(&self) {
        crate::util::lock_reset_on_poison(&self.root_cache).clear();
    }

    /// Return `true` when `config.default_cwd` resolves to an existing directory permitted by
    /// `Policy::with_base` (and outside denied/protected paths) for `p`.
    pub fn default_cwd_is_allowed(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> bool {
        Policy::with_base(self, config, p).is_ok_and(|pol| {
            pol.check_canonical(&config.default_cwd)
                .is_ok_and(|canon| canon.is_dir())
        })
    }

    /// Fail-closed execution resolution of the principal's default working directory:
    /// `principal.request_default_cwd` > `principal.default_cwd` > `config.default_cwd`
    /// > (in `Allow` mode) first permitted existing directory in `principal.roots`.
    pub fn resolve_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Result<PathBuf> {
        let pol = Policy::with_base(self, config, p)?;
        pol.resolve_default_cwd(config, p)
    }

    /// Safe display resolution for `initialize` / `tools/list` environment anchors.
    /// Returns `None` if `principal.request_default_cwd` is denied or does not exist
    /// (never leaks rejected paths) or if no permitted existing directory exists.
    pub fn effective_default_cwd_if_allowed(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Option<PathBuf> {
        Policy::with_base(self, config, p)
            .ok()?
            .effective_default_cwd_if_allowed(config, p)
    }

    /// Pick the principal's effective default working directory:
    /// - Resolves in priority order: `principal.request_default_cwd` > `principal.default_cwd`
    ///   > `config.default_cwd` > (in `Allow` mode with non-empty `p.roots`) first permitted
    ///   > existing directory before `p.roots[0]`.
    /// - Never returns a rejected `principal.request_default_cwd`.
    /// - In `Deny` (or `All`) mode, falls back to `config.default_cwd` for signature
    ///   compatibility when no higher-tier directory applies; tool execution still validates
    ///   `cwd` via `check_canonical` (fail-closed). Callers that need to avoid exposing or
    ///   assuming a denied default should use [`Self::resolve_default_cwd`] or
    ///   [`Self::effective_default_cwd_if_allowed`].
    pub fn effective_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> PathBuf {
        if (p.path_mode != crate::types::PathMode::Allow || p.roots.is_empty())
            && p.request_default_cwd.is_none()
            && p.default_cwd.is_none()
        {
            return config.default_cwd.clone();
        }
        match Policy::with_base(self, config, p) {
            Ok(pol) => pol.effective_default_cwd(config, p),
            Err(_) if p.path_mode == crate::types::PathMode::Allow && !p.roots.is_empty() => p
                .roots
                .iter()
                .find(|r| {
                    normalize(r).is_ok_and(|canon| {
                        let key = path_key(&canon);
                        !self.denied.iter().any(|d| d.contains(&key)) && canon.is_dir()
                    })
                })
                .cloned()
                .unwrap_or_else(|| p.roots[0].clone()),
            Err(_) => config.default_cwd.clone(),
        }
    }
}

impl Policy {
    /// Fail-closed execution resolution of the effective default working directory:
    /// 1. `p.request_default_cwd` — if `Some(req)`, MUST pass `check_canonical` and be an
    ///    existing directory, otherwise returns `Err` (never falls back).
    /// 2. `p.default_cwd` — if `Some(cwd)` and permitted existing directory, returns it.
    /// 3. `config.default_cwd` — if permitted existing directory, returns it.
    /// 4. In `Allow` mode, first permitted existing directory in `p.roots`.
    /// 5. Otherwise returns `Err(Code::PermissionDenied)`.
    pub fn resolve_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Result<PathBuf> {
        if let Some(req) = &p.request_default_cwd {
            let canon = self.check_canonical(req)?;
            if !canon.is_dir() {
                return Err(Failure::invalid(
                    "Requested default_cwd does not exist or is not a directory",
                ));
            }
            return Ok(req.clone());
        }
        if let Some(cred_cwd) = &p.default_cwd
            && self
                .check_canonical(cred_cwd)
                .is_ok_and(|canon| canon.is_dir())
        {
            return Ok(cred_cwd.clone());
        }
        if self
            .check_canonical(&config.default_cwd)
            .is_ok_and(|canon| canon.is_dir())
        {
            return Ok(config.default_cwd.clone());
        }
        if p.path_mode == crate::types::PathMode::Allow
            && let Some(root) = p
                .roots
                .iter()
                .find(|r| self.check_canonical(r).is_ok_and(|canon| canon.is_dir()))
        {
            return Ok(root.clone());
        }
        Err(Failure::new(
            Code::PermissionDenied,
            "No accessible default working directory is available for this credential",
            "Pass an explicit allowed path or update the credential's roots / default_cwd.",
        ))
    }

    /// Safe display resolution of the effective default working directory.
    /// - If `p.request_default_cwd` is `Some(req)`: returns `Some(req)` only when `req` passes
    ///   `check_canonical` and is an existing directory; otherwise returns `None` (never leaks
    ///   a rejected or missing requested path).
    /// - Otherwise checks `p.default_cwd`, then `config.default_cwd`, and in `Allow` mode scans
    ///   `p.roots` for the first permitted existing directory.
    /// - In `Deny` (or `All`) mode, returns `None` when neither `p.default_cwd` nor
    ///   `config.default_cwd` is permitted and existing.
    pub fn effective_default_cwd_if_allowed(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Option<PathBuf> {
        if let Some(req) = &p.request_default_cwd {
            return self
                .check_canonical(req)
                .is_ok_and(|canon| canon.is_dir())
                .then(|| req.clone());
        }
        if let Some(cred_cwd) = &p.default_cwd
            && self
                .check_canonical(cred_cwd)
                .is_ok_and(|canon| canon.is_dir())
        {
            return Some(cred_cwd.clone());
        }
        if self
            .check_canonical(&config.default_cwd)
            .is_ok_and(|canon| canon.is_dir())
        {
            return Some(config.default_cwd.clone());
        }
        if p.path_mode == crate::types::PathMode::Allow {
            return p
                .roots
                .iter()
                .find(|r| self.check_canonical(r).is_ok_and(|canon| canon.is_dir()))
                .cloned();
        }
        None
    }

    /// Pick the principal's effective default working directory using this already-constructed
    /// `Policy`:
    /// - Checks `p.request_default_cwd` (only if permitted existing dir; never returns a denied
    ///   requested path), then `p.default_cwd` (only if permitted existing dir), then
    ///   `config.default_cwd`, and in `Allow` mode scans `p.roots` before falling back to
    ///   `p.roots[0]`.
    /// - In `Deny` (or `All`) mode, falls back to `config.default_cwd` for signature
    ///   compatibility when no higher-tier directory is permitted; tool execution still validates
    ///   `cwd` via `check_canonical` (fail-closed).
    pub fn effective_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> PathBuf {
        if let Some(req) = &p.request_default_cwd
            && self.check_canonical(req).is_ok_and(|canon| canon.is_dir())
        {
            return req.clone();
        }
        if let Some(cred_cwd) = &p.default_cwd
            && self
                .check_canonical(cred_cwd)
                .is_ok_and(|canon| canon.is_dir())
        {
            return cred_cwd.clone();
        }
        if p.path_mode != crate::types::PathMode::Allow || p.roots.is_empty() {
            return config.default_cwd.clone();
        }
        if self
            .check_canonical(&config.default_cwd)
            .is_ok_and(|canon| canon.is_dir())
        {
            return config.default_cwd.clone();
        }
        p.roots
            .iter()
            .find(|r| self.check_canonical(r).is_ok_and(|canon| canon.is_dir()))
            .cloned()
            .unwrap_or_else(|| p.roots[0].clone())
    }

    #[cfg(test)]
    pub fn unrestricted_for_test(root: &Path) -> Self {
        let canon = std::fs::canonicalize(root).expect("canonicalize test root");
        Self {
            path_mode: crate::types::PathMode::Allow,
            display_roots: Arc::new(vec![clean_path(&canon)]),
            roots: Arc::new(vec![Prefix::from_path(&canon)]),
            denied: Arc::new(vec![]),
            protect_sensitive_paths: true,
        }
    }
    pub fn new(config: &crate::Config, p: &crate::auth::Principal) -> Result<Self> {
        let base = BasePolicy::new(config)?;
        Self::with_base(&base, config, p)
    }
    pub fn with_base(
        base: &BasePolicy,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Result<Self> {
        let path_mode = p.path_mode;
        let raw_roots: &[PathBuf] = match path_mode {
            crate::types::PathMode::Allow => {
                if p.roots.is_empty() {
                    std::slice::from_ref(&config.default_cwd)
                } else {
                    p.roots.as_slice()
                }
            }
            crate::types::PathMode::All | crate::types::PathMode::Deny => &[],
        };
        let raw_denied: &[PathBuf] = match path_mode {
            // Defense-in-depth: merge `p.denied_paths` in `Allow` mode too so malformed
            // credentials carrying both `roots` and `denied_paths` still fail closed.
            crate::types::PathMode::Deny | crate::types::PathMode::Allow => {
                p.denied_paths.as_slice()
            }
            crate::types::PathMode::All => &[],
        };
        let cacheable = raw_denied.is_empty();
        let cache_key = (path_mode, raw_roots.to_vec(), raw_denied.to_vec());
        if cacheable
            && let Some((roots, display_roots, denied)) =
                crate::util::lock_reset_on_poison(&base.root_cache)
                    .get(&cache_key)
                    .cloned()
        {
            return Ok(Self {
                path_mode,
                roots,
                display_roots,
                denied,
                protect_sensitive_paths: config.advanced.protect_sensitive_paths,
            });
        }
        let mut roots = Vec::with_capacity(raw_roots.len());
        let mut display_roots = Vec::with_capacity(raw_roots.len());
        for r in raw_roots {
            let norm = normalize(r)?;
            display_roots.push(clean_path(&norm));
            roots.push(Prefix::from_path(&norm));
        }
        let denied = if raw_denied.is_empty() {
            base.denied.clone()
        } else {
            let mut merged = Vec::with_capacity(base.denied.len() + raw_denied.len());
            merged.extend(base.denied.iter().cloned());
            for d in raw_denied {
                let norm = normalize(d)?;
                merged.push(Prefix::from_path(&norm));
            }
            Arc::new(merged)
        };
        let roots = Arc::new(roots);
        let display_roots = Arc::new(display_roots);
        if cacheable {
            let mut cache = crate::util::lock_reset_on_poison(&base.root_cache);
            if cache.len() >= 64 {
                cache.clear();
            }
            cache.insert(
                cache_key,
                (
                    Arc::clone(&roots),
                    Arc::clone(&display_roots),
                    Arc::clone(&denied),
                ),
            );
        }
        Ok(Self {
            path_mode,
            roots,
            display_roots,
            denied,
            protect_sensitive_paths: base.protect_sensitive_paths,
        })
    }
    pub fn is_root(&self, path: &Path) -> Result<bool> {
        let actual = normalize(path)?;
        if actual.parent().is_none() {
            return Ok(true);
        }
        if self.path_mode != crate::types::PathMode::Allow {
            return Ok(false);
        }
        let key = path_key(&actual);
        Ok(self.roots.iter().any(|root| root.exact == key))
    }
    fn check_normalized_access(&self, path: &Path) -> Result<()> {
        let key = path_key(path);
        if self.denied.iter().any(|denied| denied.contains(&key)) {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Path belongs to a denied directory or protected executor data",
                "Choose a path outside denied directories and protected executor data.",
            ));
        }
        if self.path_mode == crate::types::PathMode::Allow
            && !self.roots.iter().any(|root| root.contains(&key))
        {
            let granted = self
                .display_roots
                .iter()
                .map(|r| r.display().to_string())
                .collect::<Vec<_>>()
                .join(", ");
            return Err(Failure::new(
                Code::PermissionDenied,
                "Path is outside granted workspaces or belongs to protected executor data",
                format!(
                    "Granted roots: [{granted}]. Use a path inside a granted root, or update path policy via Web UI / `reach token update`."
                ),
            ));
        }
        Ok(())
    }
    pub fn check(&self, path: &Path) -> Result<()> {
        self.check_canonical(path).map(|_| ())
    }
    pub fn check_canonical(&self, path: &Path) -> Result<PathBuf> {
        match normalize(path) {
            Ok(actual) => {
                self.check_normalized_access(&actual)?;
                Ok(actual)
            }
            Err(err) => {
                if path.is_absolute()
                    && !path.components().any(|c| matches!(c, Component::ParentDir))
                    && let Err(denied) = self.check_normalized_access(path)
                {
                    return Err(denied);
                }
                Err(err)
            }
        }
    }
    /// Canonicalize and check `path`'s parent directory against granted roots and denied paths,
    /// reject if the leaf itself is a symlink or Windows reparse point, validate the leaf name
    /// against Windows ADS/trailing-dot/space/reserved-device rules, and verify the joined path
    /// is not denied.
    pub fn check_canonical_no_follow_leaf(&self, path: &Path) -> Result<PathBuf> {
        if !path.is_absolute() {
            return Err(Failure::invalid("Filesystem path must be absolute"));
        }
        #[cfg(windows)]
        reject_windows_device_namespace(path)?;
        let leaf = path
            .file_name()
            .ok_or_else(|| Failure::invalid("Path must include a leaf file or directory name"))?;
        let parent = path
            .parent()
            .ok_or_else(|| Failure::invalid("Path must include a parent directory"))?;
        #[cfg(windows)]
        validate_windows_component(&leaf.to_string_lossy(), is_verbatim_path(path))?;
        let canon_parent = self.check_canonical(parent)?;
        let candidate = canon_parent.join(leaf);
        let resolved = match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(Failure::new(
                        Code::PermissionDenied,
                        "Refusing to follow symlink or reparse point at target path",
                        "Use a direct path inside a granted workspace rather than a symlink.",
                    ));
                }
                match std::fs::canonicalize(&candidate) {
                    Ok(canon) => canon,
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => candidate,
                    Err(e) => return Err(e.into()),
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => candidate,
            Err(e) => return Err(e.into()),
        };
        self.check_normalized_access(&resolved)?;
        Ok(resolved)
    }
    /// Same as `check_canonical_no_follow_leaf`, plus default sensitive-path mutation hook
    /// (`.git/hooks/*`, `.git/config`, `.git/info/attributes`, `.ssh/id_*`, `.ssh/authorized_keys`,
    /// `.ssh/config`) when `config.protect_sensitive_paths` is enabled.
    pub fn check_canonical_mutation(&self, path: &Path) -> Result<PathBuf> {
        let resolved = self.check_canonical_no_follow_leaf(path)?;
        if self.protect_sensitive_paths
            && let Some(rule) = sensitive_mutation_rule(&resolved)
        {
            return Err(Failure::new(
                Code::PermissionDenied,
                format!("{POLICY_HOOK_DENIED_PREFIX} ({rule})"),
                "Refusing to modify sensitive hooks/keys by default; set protect_sensitive_paths: false in config.json to override.",
            ));
        }
        Ok(resolved)
    }
    /// True if any denied path lies strictly inside `canon_dir` (which has already passed `check_canonical`).
    /// When false, non-symlink descendants of `canon_dir` cannot hit any denied path or escape the root.
    pub fn has_denied_descendant(&self, canon_dir: &Path) -> bool {
        if self.denied.is_empty() {
            return false;
        }
        let dir = Prefix::from_path(canon_dir);
        self.denied.iter().any(|d| dir.contains(&d.exact))
    }
    pub fn allows_walk(&self, path: &Path) -> bool {
        let key = path_key(path);
        let in_roots = self.path_mode != crate::types::PathMode::Allow
            || self.roots.iter().any(|root| root.contains(&key));
        in_roots && !self.denied.iter().any(|denied| denied.contains(&key))
    }
}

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
fn sensitive_mutation_rule(path: &Path) -> Option<&'static str> {
    let comps: Vec<String> = path
        .components()
        .filter_map(|c| match c {
            Component::Normal(os) => Some(os.to_string_lossy().into_owned()),
            _ => None,
        })
        .collect();
    for pair in comps.windows(2) {
        if comp_eq(&pair[0], ".git") {
            if comp_eq(&pair[1], "hooks") {
                return Some(".git/hooks/*");
            }
            if comp_eq(&pair[1], "config") {
                return Some(".git/config");
            }
        } else if comp_eq(&pair[0], ".ssh") {
            if comp_starts_with(&pair[1], "id_") {
                return Some(".ssh/id_*");
            }
            if comp_eq(&pair[1], "authorized_keys") {
                return Some(".ssh/authorized_keys");
            }
            if comp_eq(&pair[1], "config") {
                return Some(".ssh/config");
            }
        }
    }
    for triple in comps.windows(3) {
        if comp_eq(&triple[0], ".git")
            && comp_eq(&triple[1], "info")
            && comp_eq(&triple[2], "attributes")
        {
            return Some(".git/info/attributes");
        }
    }
    None
}

#[cfg(test)]
mod tests;
