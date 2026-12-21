use crate::error::{Code, Failure, Result};
use std::{
    collections::{HashMap, HashSet},
    path::{Component, Path, PathBuf},
    sync::{Arc, LazyLock, Mutex},
};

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

#[derive(Clone)]
pub struct Policy {
    path_mode: crate::types::PathMode,
    roots: Arc<Vec<Prefix>>,
    display_roots: Arc<Vec<PathBuf>>,
    denied: Arc<Vec<Prefix>>,
}

pub use crate::util::clean_path;
#[cfg_attr(not(windows), allow(dead_code))]
use crate::util::has_trailing_dot_or_space;

#[cfg(windows)]
fn is_verbatim_path(path: &Path) -> bool {
    matches!(
        path.components().next(),
        Some(Component::Prefix(p)) if p.kind().is_verbatim()
    )
}

pub(crate) fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
        meta.file_type().is_symlink()
            || (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT != 0)
    }
    #[cfg(not(windows))]
    {
        meta.file_type().is_symlink()
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_windows_reserved_device(name: &str) -> bool {
    let stem = name.split('.').next().unwrap_or(name).trim_end_matches(' ');
    if stem.eq_ignore_ascii_case("CON")
        || stem.eq_ignore_ascii_case("PRN")
        || stem.eq_ignore_ascii_case("AUX")
        || stem.eq_ignore_ascii_case("NUL")
    {
        return true;
    }
    if let [p0, p1, p2, digit] = *stem.as_bytes()
        && ([p0, p1, p2].eq_ignore_ascii_case(b"COM") || [p0, p1, p2].eq_ignore_ascii_case(b"LPT"))
        && digit.is_ascii_digit()
    {
        return true;
    }
    false
}

#[cfg_attr(not(windows), allow(dead_code))]
fn validate_windows_component(name: &str, is_verbatim: bool) -> Result<()> {
    if name.contains(':') {
        let (preview, _) = crate::util::truncate_chars(name, 32);
        return Err(Failure::invalid(format!(
            "Path component '{preview}' must not contain ':' (NTFS alternate data streams are forbidden; if this is a Windows drive like 'D:', check for accidental double-joined absolute paths — pass absolute paths as-is or use relative paths with cwd)"
        )));
    }
    if !is_verbatim && has_trailing_dot_or_space(name) {
        return Err(Failure::invalid(
            "Path component must not end with a trailing dot or space",
        ));
    }
    if is_windows_reserved_device(name) {
        return Err(Failure::invalid(
            "Path component uses a reserved Windows device name",
        ));
    }
    Ok(())
}

#[cfg_attr(not(windows), allow(dead_code))]
fn is_windows_device_namespace(raw: &str) -> bool {
    let bytes = raw.as_bytes();
    let is_sep = |b: u8| matches!(b, b'\\' | b'/');
    // Reject NT object manager namespace (`\??\`).
    if bytes.len() >= 4
        && is_sep(bytes[0])
        && bytes[1] == b'?'
        && bytes[2] == b'?'
        && is_sep(bytes[3])
    {
        return true;
    }
    // Count leading path separators.
    let leading_seps = bytes.iter().take_while(|&&b| is_sep(b)).count();
    if leading_seps < 2 {
        return false;
    }
    let rest = &raw[leading_seps..];
    let mut rest_bytes = rest.bytes();
    match (rest_bytes.next(), rest_bytes.next()) {
        // Win32 device namespace (`\\.\...`, `//./...`, and multi-slash variants like `\\\.\...`).
        (Some(b'.'), Some(sep)) if is_sep(sep) => true,
        // Extended-length prefix (`\\?\...`): allow standard `\\?\C:\...` and `\\?\UNC\...`,
        // but reject multi-slash variants and device/volume/pipe/globalroot escapes.
        (Some(b'?'), Some(sep)) if is_sep(sep) => {
            if leading_seps > 2 {
                return true;
            }
            let after = &rest[2..];
            let lower: String = after
                .bytes()
                .take(12)
                .map(|b| {
                    if b == b'/' {
                        '\\'
                    } else {
                        (b as char).to_ascii_lowercase()
                    }
                })
                .collect();
            lower.starts_with("globalroot\\")
                || lower.starts_with("pipe\\")
                || lower.starts_with("volume{")
        }
        _ => false,
    }
}

#[cfg_attr(not(windows), allow(dead_code))]
fn reject_windows_device_namespace(path: &Path) -> Result<()> {
    if is_windows_device_namespace(&path.to_string_lossy()) {
        return Err(Failure::invalid(
            "Windows device namespace paths (`\\\\.\\`) are forbidden",
        ));
    }
    Ok(())
}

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

fn normalize(path: &Path) -> Result<PathBuf> {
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

#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_windows_path_key(raw: &str) -> String {
    let lowered = if raw.is_ascii() {
        let mut out = Vec::with_capacity(raw.len());
        for &b in raw.as_bytes() {
            out.push(if b == b'/' {
                b'\\'
            } else {
                b.to_ascii_lowercase()
            });
        }
        String::from_utf8(out).expect("ascii")
    } else {
        let mut out = String::with_capacity(raw.len());
        for ch in raw.chars() {
            if ch == '/' {
                out.push('\\');
            } else {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
        out
    };
    if let Some(unc) = lowered.strip_prefix(r"\\?\unc\") {
        format!(r"\\{unc}")
    } else if let Some(rest) = lowered.strip_prefix(r"\\?\") {
        rest.to_owned()
    } else {
        lowered
    }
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
        path.to_string_lossy().into_owned()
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
}
impl BasePolicy {
    pub fn new(config: &crate::Config) -> Result<Self> {
        let mut denied = vec![
            config.auth_file.clone(),
            crate::auth::lock_path_for(&config.auth_file),
            config.state_dir.clone(),
        ];
        if let Some(exe_paths) = CURRENT_EXE_PATHS.as_ref() {
            denied.extend(exe_paths.iter().cloned());
        } else {
            denied.extend(exe_denied_paths(std::env::current_exe()?));
        }
        denied.extend(config.protected_paths.iter().cloned());
        if let Some(admin) = &config.admin {
            denied.push(admin.tickets_file.clone());
            denied.push(crate::auth::lock_path_for(&admin.tickets_file));
        }
        let prefixes = Arc::new(
            denied
                .iter()
                .map(|p| normalize(p).map(|n| Prefix::from_path(&n)))
                .collect::<Result<Vec<_>>>()?,
        );
        Ok(Self {
            denied: prefixes,
            root_cache: Arc::new(Mutex::new(HashMap::new())),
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
        let cache_key = (path_mode, raw_roots.to_vec(), raw_denied.to_vec());
        if let Some((roots, display_roots, denied)) =
            crate::util::lock_reset_on_poison(&base.root_cache)
                .get(&cache_key)
                .cloned()
        {
            return Ok(Self {
                path_mode,
                roots,
                display_roots,
                denied,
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
        {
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
                    "Granted roots: [{granted}]. Use a path inside a granted root, or update path policy via Web UI / `reach token roots`."
                ),
            ));
        }
        Ok(())
    }
    pub fn check(&self, path: &Path) -> Result<()> {
        self.check_canonical(path).map(|_| ())
    }
    pub fn check_canonical(&self, path: &Path) -> Result<PathBuf> {
        let actual = normalize(path)?;
        self.check_normalized_access(&actual)?;
        Ok(actual)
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
        match std::fs::symlink_metadata(&candidate) {
            Ok(meta) => {
                if is_symlink_or_reparse(&meta) {
                    return Err(Failure::new(
                        Code::PermissionDenied,
                        "Refusing to follow symlink or reparse point at target path",
                        "Use a direct path inside a granted workspace rather than a symlink.",
                    ));
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(e) => return Err(e.into()),
        }
        self.check_normalized_access(&candidate)?;
        Ok(candidate)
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

#[cfg(test)]
mod tests {
    use super::*;
    use crate::types::PathMode;

    fn test_config(project: &Path, state: &Path, auth: &Path) -> crate::Config {
        crate::Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            auth_file: auth.to_path_buf(),
            default_cwd: project.to_path_buf(),
            state_dir: state.to_path_buf(),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            shell: Default::default(),
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
        }
    }

    fn test_policy(project: &Path, state: &Path, auth: &Path) -> Policy {
        let mut p = crate::auth::Principal::full("a");
        p.path_mode = PathMode::Allow;
        p.roots = vec![project.to_path_buf()];
        Policy::new(&test_config(project, state, auth), &p).unwrap()
    }

    #[test]
    fn workspace_and_secret_paths_cannot_be_reached_by_parent_components() {
        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let state = d.path().join("private");
        std::fs::create_dir(&state).unwrap();
        let auth = state.join("credentials.json");
        std::fs::write(&auth, b"{}").unwrap();
        let p = test_policy(&project, &state, &auth);
        assert!(p.check(&project.join("new/file")).is_ok());
        assert!(
            p.check(&project.join("../private/credentials.json"))
                .is_err()
        );
        assert!(p.check(&auth).is_err());
        // `..` in non-existent suffix is rejected immediately.
        assert!(p.check(&project.join("missing/../ok.txt")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn symlink_parent_traversal_and_dangling_symlinks_are_rejected() {
        use std::os::unix::fs::symlink;

        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("project");
        let outside = d.path().join("outside");
        let outside_sub = outside.join("sub");
        let state = d.path().join("private");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&outside_sub).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let auth = state.join("credentials.json");
        std::fs::write(&auth, b"{}").unwrap();
        std::fs::write(outside.join("secret.txt"), b"secret").unwrap();

        // Symlink inside project pointing to outside/sub; traversing `..` must resolve
        // through the symlink target to `outside`, NOT lexically back to `project`.
        let link = project.join("escape_link");
        symlink(&outside_sub, &link).unwrap();

        let p = test_policy(&project, &state, &auth);
        let err = p
            .check_canonical(&link.join("..").join("secret.txt"))
            .unwrap_err();
        assert_eq!(err.code, Code::PermissionDenied);

        // Even `link/..` alone resolves to `outside`, which is outside `project`.
        let err = p.check_canonical(&link.join("..")).unwrap_err();
        assert_eq!(err.code, Code::PermissionDenied);

        // Dangling symlink must be rejected with PermissionDenied.
        let dangling = project.join("dangling");
        symlink(outside.join("nonexistent_target"), &dangling).unwrap();
        let err = p.check_canonical(&dangling).unwrap_err();
        assert_eq!(err.code, Code::PermissionDenied);
        let err = p.check_canonical(&dangling.join("child.txt")).unwrap_err();
        assert_eq!(err.code, Code::PermissionDenied);
    }

    #[cfg(unix)]
    #[test]
    fn check_canonical_no_follow_leaf_refuses_leaf_symlink_and_allows_regular_or_missing() {
        use std::os::unix::fs::symlink;

        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("project");
        let state = d.path().join("private");
        std::fs::create_dir_all(&project).unwrap();
        std::fs::create_dir_all(&state).unwrap();
        let auth = state.join("credentials.json");
        std::fs::write(&auth, b"{}").unwrap();
        let regular = project.join("real.txt");
        std::fs::write(&regular, b"ok").unwrap();
        let leaf_link = project.join("link.txt");
        symlink(&regular, &leaf_link).unwrap();

        let p = test_policy(&project, &state, &auth);
        // Existing regular file passes.
        assert!(p.check_canonical_no_follow_leaf(&regular).is_ok());
        // Non-existent leaf inside valid parent passes.
        assert!(
            p.check_canonical_no_follow_leaf(&project.join("brand_new.txt"))
                .is_ok()
        );
        // Leaf symlink (even pointing inside the same workspace) is refused.
        let err = p.check_canonical_no_follow_leaf(&leaf_link).unwrap_err();
        assert_eq!(err.code, Code::PermissionDenied);
        // Denied leaf is refused.
        let denied_dir = project.join("denied_sub");
        std::fs::create_dir_all(&denied_dir).unwrap();
        let mut c = test_config(&project, &state, &auth);
        c.protected_paths.push(denied_dir.clone());
        let p2 = Policy::new(&c, &crate::auth::Principal::full("a")).unwrap();
        let err = p2.check_canonical_no_follow_leaf(&denied_dir).unwrap_err();
        assert_eq!(err.code, Code::PermissionDenied);
    }

    #[test]
    fn windows_component_validation_blocks_ads_trailing_dot_space_and_devices() {
        // Normal names pass.
        assert!(validate_windows_component("readme.md", false).is_ok());
        assert!(validate_windows_component("console.txt", false).is_ok());
        assert!(validate_windows_component("com10.log", false).is_ok());

        // NTFS Alternate Data Streams (`:`) and accidental double-joined drive letters.
        assert!(validate_windows_component("file.txt:stream", false).is_err());
        assert!(validate_windows_component("file.txt::$DATA", false).is_err());
        assert!(validate_windows_component("file.txt:stream", true).is_err());
        let drive_err = validate_windows_component("D:", false).unwrap_err();
        assert_eq!(drive_err.code, Code::InvalidArguments);
        assert!(
            drive_err.message.contains("'D:'") && drive_err.message.contains("double-joined"),
            "expected actionable double-join hint, got: {}",
            drive_err.message
        );

        // Trailing dot or space (non-verbatim rejected, verbatim allowed).
        assert!(validate_windows_component("file.", false).is_err());
        assert!(validate_windows_component("file ", false).is_err());
        assert!(validate_windows_component("file.", true).is_ok());
        assert!(validate_windows_component("file ", true).is_ok());

        // Reserved Windows device names (with or without extensions, case-insensitive).
        for bad in [
            "CON",
            "con",
            "PRN",
            "AUX",
            "NUL",
            "COM0",
            "com0",
            "COM1",
            "com9",
            "LPT0",
            "lpt0",
            "LPT1",
            "lpt9",
            "CON.txt",
            "nul.tar.gz",
            "LPT3.log",
            "CON .txt",
        ] {
            assert!(
                validate_windows_component(bad, false).is_err(),
                "expected {bad:?} to be rejected"
            );
        }
    }

    #[test]
    fn effective_default_cwd_prefers_config_default_when_permitted_by_roots() {
        let base_dir = tempfile::tempdir().unwrap();
        let root_a = base_dir.path().join("a");
        let root_b = base_dir.path().join("b");
        let sub_b = root_b.join("work");
        let protected_b = root_b.join("secret");
        let outside = base_dir.path().join("out");
        let state_dir = base_dir.path().join("state");
        std::fs::create_dir_all(&root_a).unwrap();
        std::fs::create_dir_all(&sub_b).unwrap();
        std::fs::create_dir_all(&protected_b).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let auth_file = state_dir.join("credentials.json");
        let make_cfg = |default_cwd: PathBuf| {
            let mut c = test_config(&default_cwd, &state_dir, &auth_file);
            c.protected_paths = vec![protected_b.clone()];
            c
        };
        let make_principal = |roots: Vec<PathBuf>| crate::auth::Principal {
            credential_id: "cred1".into(),
            id: "agent".into(),
            scopes: vec!["read".into()],
            path_mode: if roots.is_empty() {
                PathMode::All
            } else {
                PathMode::Allow
            },
            roots,
            denied_paths: vec![],
            default_cwd: None,
            request_default_cwd: None,
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
        };

        let p = make_principal(vec![root_a.clone(), root_b.clone()]);

        // config.default_cwd matches second root -> prefer config.default_cwd over roots[0].
        let cfg = make_cfg(root_b.clone());
        let base = BasePolicy::new(&cfg).unwrap();
        assert_eq!(base.effective_default_cwd(&cfg, &p), root_b);

        // config.default_cwd is a subdirectory of second root -> still preferred.
        let cfg = make_cfg(sub_b.clone());
        assert_eq!(base.effective_default_cwd(&cfg, &p), sub_b);

        // config.default_cwd is inside a root but denied by protected_paths -> fall back to roots[0].
        let cfg = make_cfg(protected_b.clone());
        assert_eq!(base.effective_default_cwd(&cfg, &p), root_a);

        // config.default_cwd inside root_b but nonexistent -> fall back to roots[0].
        let missing_b = root_b.join("does-not-exist");
        let cfg = make_cfg(missing_b);
        assert_eq!(base.effective_default_cwd(&cfg, &p), root_a);

        // config.default_cwd outside all roots -> fall back to roots[0].
        let cfg = make_cfg(outside.clone());
        assert_eq!(base.effective_default_cwd(&cfg, &p), root_a);

        // Empty roots -> use config.default_cwd directly.
        let p_empty = make_principal(vec![]);
        assert_eq!(base.effective_default_cwd(&cfg, &p_empty), outside);
    }

    #[test]
    fn base_policy_denies_auth_and_admin_ticket_lock_files() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("ws");
        std::fs::create_dir_all(&workspace).unwrap();
        let auth_file = workspace.join("credentials.json");
        let tickets_file = workspace.join("login-tickets.json");
        let state_dir = d.path().join("state");
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::write(&auth_file, b"{}").unwrap();
        std::fs::write(&tickets_file, b"{}").unwrap();

        let mut cfg = test_config(&workspace, &state_dir, &auth_file);
        cfg.admin = Some(crate::config::AdminConfig {
            listen: "127.0.0.1:2".parse().unwrap(),
            tickets_file: tickets_file.clone(),
        });
        let pol = Policy::new(&cfg, &crate::auth::Principal::full("a")).unwrap();
        assert_eq!(
            pol.check(&crate::auth::lock_path_for(&auth_file))
                .unwrap_err()
                .code,
            Code::PermissionDenied
        );
        assert_eq!(
            pol.check(&crate::auth::lock_path_for(&tickets_file))
                .unwrap_err()
                .code,
            Code::PermissionDenied
        );
    }

    #[test]
    fn effective_default_cwd_scans_roots_skipping_denied_missing_and_invalid_first_root() {
        let d = tempfile::tempdir().unwrap();
        let denied_root = d.path().join("denied_root");
        let missing_root = d.path().join("missing_root");
        let good_root = d.path().join("good_root");
        let outside = d.path().join("outside");
        let state_dir = d.path().join("state");
        std::fs::create_dir_all(&denied_root).unwrap();
        std::fs::create_dir_all(&good_root).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();

        let auth_file = state_dir.join("credentials.json");
        let mut cfg = test_config(&outside, &state_dir, &auth_file);
        cfg.protected_paths = vec![denied_root.clone()];
        let base = BasePolicy::new(&cfg).unwrap();

        // roots[0] is denied, roots[1] is missing, roots[2] is a valid permitted directory.
        let p1 = crate::auth::Principal {
            credential_id: "c1".into(),
            id: "agent".into(),
            scopes: vec!["read".into()],
            path_mode: PathMode::Allow,
            roots: vec![denied_root.clone(), missing_root.clone(), good_root.clone()],
            denied_paths: vec![],
            default_cwd: None,
            request_default_cwd: None,
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
        };
        assert_eq!(base.effective_default_cwd(&cfg, &p1), good_root);

        // Policy::with_base fails when roots[0] is relative; BasePolicy fallback still scans
        // and skips denied/missing roots to pick good_root.
        let p2 = crate::auth::Principal {
            credential_id: "c2".into(),
            id: "agent".into(),
            scopes: vec!["read".into()],
            path_mode: PathMode::Allow,
            roots: vec![
                PathBuf::from("relative/not_allowed"),
                denied_root.clone(),
                missing_root.clone(),
                good_root.clone(),
            ],
            denied_paths: vec![],
            default_cwd: None,
            request_default_cwd: None,
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
        };
        assert!(Policy::with_base(&base, &cfg, &p2).is_err());
        assert_eq!(base.effective_default_cwd(&cfg, &p2), good_root);

        // If every root is invalid/missing, still falls back infallibly to roots[0].
        let p3 = crate::auth::Principal {
            credential_id: "c3".into(),
            id: "agent".into(),
            scopes: vec!["read".into()],
            path_mode: PathMode::Allow,
            roots: vec![missing_root.clone(), denied_root],
            denied_paths: vec![],
            default_cwd: None,
            request_default_cwd: None,
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
        };
        assert_eq!(base.effective_default_cwd(&cfg, &p3), missing_root);
    }

    #[test]
    fn path_mode_all_allow_deny_self_protection_and_root_guard() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("ws");
        let sibling = d.path().join("sibling");
        let blocked = sibling.join("blocked");
        let state_dir = d.path().join("state");
        let protected = d.path().join("server-protected");
        std::fs::create_dir_all(&workspace).unwrap();
        std::fs::create_dir_all(&blocked).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        std::fs::create_dir_all(&protected).unwrap();
        let auth_file = state_dir.join("credentials.json");
        crate::auth::Store::default().save(&auth_file).unwrap();
        let sibling_ok = sibling.join("ok.txt");
        let blocked_file = blocked.join("nope.txt");
        let protected_file = protected.join("secret.txt");
        std::fs::write(&sibling_ok, b"ok").unwrap();
        std::fs::write(&blocked_file, b"nope").unwrap();
        std::fs::write(&protected_file, b"sec").unwrap();

        let mut cfg = test_config(&workspace, &state_dir, &auth_file);
        cfg.protected_paths = vec![protected.clone()];
        let base = BasePolicy::new(&cfg).unwrap();

        // 1. PathMode::All permits sibling outside default_cwd, still blocks Reach self/protected files & root delete.
        let p_all = crate::auth::Principal::full("all");
        let pol_all = Policy::with_base(&base, &cfg, &p_all).unwrap();
        assert!(pol_all.check(&sibling_ok).is_ok());
        assert!(pol_all.check(&blocked_file).is_ok());
        assert_eq!(
            pol_all.check(&auth_file).unwrap_err().code,
            Code::PermissionDenied
        );
        assert_eq!(
            pol_all.check(&protected_file).unwrap_err().code,
            Code::PermissionDenied
        );
        assert_eq!(
            pol_all.check(&state_dir.join("tasks")).unwrap_err().code,
            Code::PermissionDenied
        );
        // Filesystem root guard must always trigger is_root even under PathMode::All.
        let fs_root = workspace
            .ancestors()
            .last()
            .expect("filesystem root")
            .to_path_buf();
        assert!(
            pol_all.is_root(&fs_root).unwrap(),
            "filesystem root {} must be protected by is_root",
            fs_root.display()
        );

        // 2. PathMode::Deny permits sibling outside default_cwd, blocks denied subtree & walk, still blocks protected.
        let mut p_deny = crate::auth::Principal::full("deny");
        p_deny.path_mode = PathMode::Deny;
        p_deny.denied_paths = vec![blocked.clone()];
        let pol_deny = Policy::with_base(&base, &cfg, &p_deny).unwrap();
        assert!(pol_deny.check(&sibling_ok).is_ok());
        assert_eq!(
            pol_deny.check(&blocked_file).unwrap_err().code,
            Code::PermissionDenied
        );
        assert_eq!(
            pol_deny.check(&protected_file).unwrap_err().code,
            Code::PermissionDenied
        );
        let canon_sibling = std::fs::canonicalize(&sibling).unwrap();
        let canon_blocked = std::fs::canonicalize(&blocked).unwrap();
        assert!(pol_deny.allows_walk(&canon_sibling));
        assert!(!pol_deny.allows_walk(&canon_blocked));
        assert!(pol_deny.has_denied_descendant(&canon_sibling));

        // 3. PathMode::Allow blocks sibling outside roots.
        let mut p_allow = crate::auth::Principal::full("allow");
        p_allow.path_mode = PathMode::Allow;
        p_allow.roots = vec![workspace.clone()];
        let pol_allow = Policy::with_base(&base, &cfg, &p_allow).unwrap();
        assert!(pol_allow.check(&workspace.join("ok.txt")).is_ok());
        assert_eq!(
            pol_allow.check(&sibling_ok).unwrap_err().code,
            Code::PermissionDenied
        );

        // 4. Config prompt mode precedence and host_label validation.
        assert_eq!(
            cfg.resolve_prompt_mode(None, None),
            crate::types::PromptMode::Code
        );
        assert_eq!(
            cfg.resolve_prompt_mode(None, Some(crate::types::PromptMode::Remote)),
            crate::types::PromptMode::Remote
        );
        assert_eq!(
            cfg.resolve_prompt_mode(
                Some(crate::types::PromptMode::Code),
                Some(crate::types::PromptMode::Remote)
            ),
            crate::types::PromptMode::Code
        );
        let mut bad_cfg = cfg.clone();
        bad_cfg.host_label = Some("bad`label".into());
        assert!(bad_cfg.validate_with_options(false).is_err());
        bad_cfg.host_label = Some("line1\nline2".into());
        assert!(bad_cfg.validate_with_options(false).is_err());
        bad_cfg.host_label = Some("gpu-box_01.local".into());
        assert!(bad_cfg.validate_with_options(false).is_ok());
    }

    #[test]
    fn three_tier_default_cwd_resolution_is_fail_closed_and_safe() {
        let d = tempfile::tempdir().unwrap();
        let root_a = d.path().join("root_a");
        let root_b = d.path().join("root_b");
        let cred_dir = root_a.join("cred");
        let req_dir = root_b.join("req");
        let outside = d.path().join("outside");
        let protected = root_a.join("protected");
        let state_dir = d.path().join("state");
        std::fs::create_dir_all(&cred_dir).unwrap();
        std::fs::create_dir_all(&req_dir).unwrap();
        std::fs::create_dir_all(&outside).unwrap();
        std::fs::create_dir_all(&protected).unwrap();
        std::fs::create_dir_all(&state_dir).unwrap();
        let a_file = root_a.join("file.txt");
        std::fs::write(&a_file, b"hello").unwrap();

        let auth_file = state_dir.join("credentials.json");
        let mut cfg = test_config(&root_a, &state_dir, &auth_file);
        cfg.protected_paths = vec![protected.clone()];
        let base = BasePolicy::new(&cfg).unwrap();

        let mut p = crate::auth::Principal::full("tiered");
        p.path_mode = PathMode::Allow;
        p.roots = vec![root_a.clone(), root_b.clone()];
        p.default_cwd = Some(cred_dir.clone());
        p.request_default_cwd = Some(req_dir.clone());

        // Tier 1 beats Tier 2 and Tier 3.
        assert_eq!(base.resolve_default_cwd(&cfg, &p).unwrap(), req_dir);
        assert_eq!(
            base.effective_default_cwd_if_allowed(&cfg, &p),
            Some(req_dir.clone())
        );
        assert_eq!(base.effective_default_cwd(&cfg, &p), req_dir);

        // Request outside roots -> fail-closed Err, safe display None, never leaks or falls back.
        p.request_default_cwd = Some(outside.clone());
        assert_eq!(
            base.resolve_default_cwd(&cfg, &p).unwrap_err().code,
            Code::PermissionDenied
        );
        assert!(base.effective_default_cwd_if_allowed(&cfg, &p).is_none());
        assert_ne!(base.effective_default_cwd(&cfg, &p), outside);

        // Request inside protected_paths -> fail-closed Err, safe display None.
        p.request_default_cwd = Some(protected.clone());
        assert_eq!(
            base.resolve_default_cwd(&cfg, &p).unwrap_err().code,
            Code::PermissionDenied
        );
        assert!(base.effective_default_cwd_if_allowed(&cfg, &p).is_none());
        assert_ne!(base.effective_default_cwd(&cfg, &p), protected);

        // Request missing or regular file -> fail-closed InvalidArguments, safe display None.
        p.request_default_cwd = Some(root_a.join("missing"));
        assert_eq!(
            base.resolve_default_cwd(&cfg, &p).unwrap_err().code,
            Code::InvalidArguments
        );
        assert!(base.effective_default_cwd_if_allowed(&cfg, &p).is_none());
        p.request_default_cwd = Some(a_file);
        assert_eq!(
            base.resolve_default_cwd(&cfg, &p).unwrap_err().code,
            Code::InvalidArguments
        );
        assert!(base.effective_default_cwd_if_allowed(&cfg, &p).is_none());

        // Request None -> Tier 2 (cred_dir) beats Tier 3 (config.default_cwd = root_a).
        p.request_default_cwd = None;
        assert_eq!(base.resolve_default_cwd(&cfg, &p).unwrap(), cred_dir);
        assert_eq!(
            base.effective_default_cwd_if_allowed(&cfg, &p),
            Some(cred_dir)
        );

        // Tier 2 denied -> falls back to Tier 3 (config.default_cwd = root_a).
        p.default_cwd = Some(protected);
        assert_eq!(base.resolve_default_cwd(&cfg, &p).unwrap(), root_a);
        assert_eq!(
            base.effective_default_cwd_if_allowed(&cfg, &p),
            Some(root_a.clone())
        );

        // Deny mode with protected config.default_cwd and no valid higher tier -> Err / None.
        let mut cfg_denied = test_config(&outside, &state_dir, &auth_file);
        cfg_denied.protected_paths = vec![outside.clone()];
        let base_denied = BasePolicy::new(&cfg_denied).unwrap();
        let mut p_deny = crate::auth::Principal::full("deny-cwd");
        p_deny.path_mode = PathMode::Deny;
        p_deny.denied_paths = vec![root_b.clone()];
        assert_eq!(
            base_denied
                .resolve_default_cwd(&cfg_denied, &p_deny)
                .unwrap_err()
                .code,
            Code::PermissionDenied
        );
        assert!(
            base_denied
                .effective_default_cwd_if_allowed(&cfg_denied, &p_deny)
                .is_none()
        );
    }

    #[test]
    fn default_cwd_deny_all_modes_spaces_and_fallback_matrix() {
        let d = tempfile::tempdir().unwrap();
        let cfg_dir = d.path().join("cfg_default");
        let cred_dir = d.path().join("cred default");
        let req_space_dir = d.path().join("my app");
        let sibling_ok = d.path().join("sibling_ok");
        let denied_dir = d.path().join("denied_sub");
        let protected_dir = d.path().join("protected_sub");
        let state_dir = d.path().join("state");
        for dir in [
            &cfg_dir,
            &cred_dir,
            &req_space_dir,
            &sibling_ok,
            &denied_dir,
            &protected_dir,
            &state_dir,
        ] {
            std::fs::create_dir_all(dir).unwrap();
        }
        let regular_file = cfg_dir.join("not_a_dir.txt");
        std::fs::write(&regular_file, b"content").unwrap();
        let auth_file = state_dir.join("credentials.json");
        std::fs::write(&auth_file, b"{}").unwrap();

        let mut cfg = test_config(&cfg_dir, &state_dir, &auth_file);
        cfg.protected_paths = vec![protected_dir.clone()];
        let base = BasePolicy::new(&cfg).unwrap();

        // 1. Deny mode: valid sibling request_default_cwd succeeds.
        let mut p_deny = crate::auth::Principal::full("deny-req");
        p_deny.path_mode = PathMode::Deny;
        p_deny.denied_paths = vec![denied_dir.clone()];
        p_deny.default_cwd = Some(cred_dir.clone());
        p_deny.request_default_cwd = Some(sibling_ok.clone());
        assert_eq!(base.resolve_default_cwd(&cfg, &p_deny).unwrap(), sibling_ok);
        assert_eq!(
            base.effective_default_cwd_if_allowed(&cfg, &p_deny),
            Some(sibling_ok.clone())
        );

        // 2. Deny mode: request_default_cwd inside denied_paths fails closed and never leaks or falls back.
        p_deny.request_default_cwd = Some(denied_dir.clone());
        assert_eq!(
            base.resolve_default_cwd(&cfg, &p_deny).unwrap_err().code,
            Code::PermissionDenied
        );
        assert!(
            base.effective_default_cwd_if_allowed(&cfg, &p_deny)
                .is_none()
        );
        assert_ne!(base.effective_default_cwd(&cfg, &p_deny), denied_dir);

        // 3. Deny mode: Credential.default_cwd in denied_paths gracefully falls back to config.default_cwd.
        p_deny.request_default_cwd = None;
        p_deny.default_cwd = Some(denied_dir.clone());
        assert_eq!(base.resolve_default_cwd(&cfg, &p_deny).unwrap(), cfg_dir);
        assert_eq!(
            base.effective_default_cwd_if_allowed(&cfg, &p_deny),
            Some(cfg_dir.clone())
        );

        // 4. All mode: space-containing request_default_cwd succeeds; protected/state/auth fail closed.
        let mut p_all = crate::auth::Principal::full("all-req");
        p_all.path_mode = PathMode::All;
        p_all.default_cwd = Some(cred_dir.clone());
        p_all.request_default_cwd = Some(req_space_dir.clone());
        assert_eq!(
            base.resolve_default_cwd(&cfg, &p_all).unwrap(),
            req_space_dir
        );
        for blocked in [protected_dir.clone(), state_dir.clone(), auth_file.clone()] {
            p_all.request_default_cwd = Some(blocked.clone());
            assert_eq!(
                base.resolve_default_cwd(&cfg, &p_all).unwrap_err().code,
                Code::PermissionDenied,
                "All mode must block {}",
                blocked.display()
            );
            assert!(
                base.effective_default_cwd_if_allowed(&cfg, &p_all)
                    .is_none()
            );
            assert_ne!(base.effective_default_cwd(&cfg, &p_all), blocked);
        }

        // 5. Credential.default_cwd pointing to a missing path or regular file falls back to config.default_cwd.
        p_all.request_default_cwd = None;
        p_all.default_cwd = Some(d.path().join("does_not_exist"));
        assert_eq!(base.resolve_default_cwd(&cfg, &p_all).unwrap(), cfg_dir);
        p_all.default_cwd = Some(regular_file.clone());
        assert_eq!(base.resolve_default_cwd(&cfg, &p_all).unwrap(), cfg_dir);

        // 6. Explicit request_default_cwd pointing to a regular file fails closed with InvalidArguments.
        p_all.request_default_cwd = Some(regular_file);
        assert_eq!(
            base.resolve_default_cwd(&cfg, &p_all).unwrap_err().code,
            Code::InvalidArguments
        );
        assert!(
            base.effective_default_cwd_if_allowed(&cfg, &p_all)
                .is_none()
        );
    }

    #[test]
    fn windows_reserved_device_handles_4byte_non_ascii_without_panic() {
        for safe in [
            "a中.txt", "😀.png", "abé.txt", "中a", "😀", "COM10", "COMa", "COM中", "LPT",
        ] {
            assert!(
                !is_windows_reserved_device(safe),
                "safe filename must not be treated as reserved device: {safe}"
            );
            assert!(
                validate_windows_component(safe, false).is_ok(),
                "safe filename must pass Windows component validation: {safe}"
            );
        }
        for reserved in [
            "CON", "con.txt", "PRN ", "AUX.log", "nul", "COM0", "com9.txt", "LPT1 ", "lpt3.log",
        ] {
            assert!(
                is_windows_reserved_device(reserved),
                "reserved device must be detected: {reserved}"
            );
            assert_eq!(
                validate_windows_component(reserved, false)
                    .unwrap_err()
                    .code,
                Code::InvalidArguments,
                "reserved device must be rejected: {reserved}"
            );
        }

        let d = tempfile::tempdir().unwrap();
        let policy = Policy::unrestricted_for_test(d.path());
        for name in ["a中.txt", "😀.png"] {
            let p = d.path().join(name);
            std::fs::write(&p, b"ok").unwrap();
            assert!(
                policy.check(&p).is_ok(),
                "Policy::check must accept non-ASCII 4-byte stem file: {name}"
            );
        }
    }

    #[test]
    fn windows_device_namespace_prefix_is_rejected() {
        for bad in [
            r"\\.\PhysicalDrive0",
            r"\\.\NUL",
            r"\\.\nul",
            r"\\.\pipe\foo",
            r"\\.\COM1",
            r"\\.\C:\Windows\System32",
            r"\\.\Volume{12345678-1234-1234-1234-1234567890ab}\",
            r"\\.\GLOBALROOT\Device\Harddisk0\DR0",
            "//./PhysicalDrive0",
            "//./NUL",
            "//./pipe/foo",
            r"\/./PhysicalDrive0",
            r"/\.\pipe\foo",
            r"\??\C:\Windows\System32",
            r"\\\.\PhysicalDrive0",
            r"\\?\GLOBALROOT\Device\HarddiskVolume1",
            r"\\?\pipe\foo",
            r"\\?\Volume{01234567-89ab-cdef-0123-456789abcdef}\",
            r"\\\?\C:\workspace\file.txt",
        ] {
            assert!(
                is_windows_device_namespace(bad),
                "expected device namespace to be detected: {bad}"
            );
            let err = reject_windows_device_namespace(Path::new(bad)).unwrap_err();
            assert_eq!(
                err.code,
                Code::InvalidArguments,
                "expected InvalidArguments for {bad}"
            );
        }

        for safe in [
            r"\\?\C:\workspace\file.txt",
            r"\\?\UNC\server\share\file.txt",
            r"\\server\share\file.txt",
            r"C:\workspace\file.txt",
            r"C:/workspace/file.txt",
            r"\\..hidden\share",
            "/tmp/workspace/file.txt",
            "relative/path",
        ] {
            assert!(
                !is_windows_device_namespace(safe),
                "expected non-device path to pass: {safe}"
            );
            assert!(
                reject_windows_device_namespace(Path::new(safe)).is_ok(),
                "expected Ok for {safe}"
            );
        }
    }
}
