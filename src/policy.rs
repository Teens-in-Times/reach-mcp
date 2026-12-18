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
    roots: Arc<Vec<Prefix>>,
    display_roots: Arc<Vec<PathBuf>>,
    denied: Arc<Vec<Prefix>>,
}

/// Strip Windows verbatim path prefixes (`\\?\` and `\\?\UNC\`) for clean wire/display paths
/// while preserving long paths (>= 248 chars) or paths with trailing spaces/dots verbatim.
pub fn clean_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        let has_trailing_dot_or_space = |p: &str| {
            p.split('\\')
                .any(|seg| seg.ends_with(' ') || (seg.ends_with('.') && seg != "." && seg != ".."))
        };
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            if unc.len() + 2 < 248 && !has_trailing_dot_or_space(unc) {
                return PathBuf::from(format!(r"\\{unc}"));
            }
            return path.to_path_buf();
        }
        if let Some(rest) = s.strip_prefix(r"\\?\")
            && rest.len() < 248
            && rest.as_bytes().get(1) == Some(&b':')
            && !has_trailing_dot_or_space(rest)
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn is_symlink_or_reparse(meta: &std::fs::Metadata) -> bool {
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
    if stem.len() == 4 {
        let (prefix, digit) = stem.split_at(3);
        if (prefix.eq_ignore_ascii_case("COM") || prefix.eq_ignore_ascii_case("LPT"))
            && matches!(digit.as_bytes(), [b'1'..=b'9'])
        {
            return true;
        }
    }
    false
}

#[cfg_attr(not(windows), allow(dead_code))]
fn validate_windows_component(name: &str, is_verbatim: bool) -> Result<()> {
    if name.contains(':') {
        return Err(Failure::invalid(
            "Path component must not contain ':' (NTFS alternate data streams are forbidden)",
        ));
    }
    if !is_verbatim && (name.ends_with(' ') || (name.ends_with('.') && name != "." && name != ".."))
    {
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

fn normalize(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Failure::invalid("Filesystem path must be absolute"));
    }
    #[cfg(windows)]
    let is_verbatim = matches!(
        path.components().next(),
        Some(Component::Prefix(p)) if p.kind().is_verbatim()
    );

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

    let mut resolved = PathBuf::new();
    let mut canonicalized = false;
    let mut in_missing_suffix = false;

    for part in path.components() {
        match part {
            Component::Prefix(p) => {
                resolved.push(p.as_os_str());
            }
            Component::RootDir => {
                resolved.push(part.as_os_str());
            }
            Component::CurDir => {}
            Component::ParentDir => {
                if in_missing_suffix {
                    return Err(Failure::invalid(
                        "Parent directory traversal (`..`) is not allowed in non-existent path suffix",
                    ));
                }
                if !canonicalized {
                    resolved = std::fs::canonicalize(&resolved)?;
                    canonicalized = true;
                }
                let meta = std::fs::metadata(&resolved)?;
                if !meta.is_dir() {
                    return Err(Failure::invalid(
                        "Parent directory traversal through non-directory component",
                    ));
                }
                if !resolved.pop() {
                    return Err(Failure::invalid("Path escapes its root"));
                }
                resolved = std::fs::canonicalize(&resolved)?;
            }
            Component::Normal(name) => {
                #[cfg(windows)]
                validate_windows_component(&name.to_string_lossy(), is_verbatim)?;

                if in_missing_suffix {
                    resolved.push(name);
                    continue;
                }

                let candidate = resolved.join(name);
                match std::fs::canonicalize(&candidate) {
                    Ok(canon) => {
                        resolved = canon;
                        canonicalized = true;
                    }
                    Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                        match std::fs::symlink_metadata(&candidate) {
                            Ok(meta) if is_symlink_or_reparse(&meta) => {
                                return Err(Failure::new(
                                    Code::PermissionDenied,
                                    "Refusing to traverse dangling symlink or reparse point",
                                    "Use a direct path inside a granted workspace rather than a dangling symlink.",
                                ));
                            }
                            Ok(_) => return Err(e.into()),
                            Err(sm_err) if sm_err.kind() == std::io::ErrorKind::NotFound => {
                                if !canonicalized {
                                    resolved = std::fs::canonicalize(&resolved)?;
                                    canonicalized = true;
                                }
                                resolved.push(name);
                                in_missing_suffix = true;
                            }
                            Err(sm_err) => return Err(sm_err.into()),
                        }
                    }
                    Err(e) => return Err(e.into()),
                }
            }
        }
    }

    if !canonicalized {
        resolved = std::fs::canonicalize(&resolved)?;
    }
    Ok(resolved)
}

fn path_key(path: &Path) -> String {
    if cfg!(windows) {
        let s = path.to_string_lossy();
        if s.is_ascii() {
            let mut out = Vec::with_capacity(s.len());
            for &b in s.as_bytes() {
                out.push(if b == b'/' {
                    b'\\'
                } else {
                    b.to_ascii_lowercase()
                });
            }
            return String::from_utf8(out).expect("ascii");
        }
        let mut out = String::with_capacity(s.len());
        for ch in s.chars() {
            if ch == '/' {
                out.push('\\');
            } else {
                for lc in ch.to_lowercase() {
                    out.push(lc);
                }
            }
        }
        out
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

static CURRENT_EXE_PATHS: LazyLock<Option<Vec<PathBuf>>> = LazyLock::new(|| {
    let exe = std::env::current_exe().ok()?;
    let mut list = vec![exe.clone()];
    if let Some(dir) = exe.parent() {
        list.push(dir.join("conpty.dll"));
        list.push(dir.join("x64").join("OpenConsole.exe"));
    }
    Some(list)
});

type CachedRoots = (Arc<Vec<Prefix>>, Arc<Vec<PathBuf>>);

/// Pre-normalized, immutable denied-path set + bounded root-normalization cache owned by a `Hand`.
#[derive(Clone)]
pub struct BasePolicy {
    denied: Arc<Vec<Prefix>>,
    root_cache: Arc<Mutex<HashMap<Vec<PathBuf>, CachedRoots>>>,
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
            let exe = std::env::current_exe()?;
            if let Some(dir) = exe.parent() {
                denied.push(dir.join("conpty.dll"));
                denied.push(dir.join("x64").join("OpenConsole.exe"));
            }
            denied.push(exe);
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
        self.root_cache.lock().expect("policy root cache").clear();
    }

    /// Pick the principal's effective default working directory:
    /// prefer `config.default_cwd` whenever it is an existing directory permitted by
    /// `Policy::with_base` (inside an authorized root and outside all denied/protected paths);
    /// otherwise scan `p.roots` for the first permitted existing directory before falling back
    /// to `p.roots[0]`.
    pub fn effective_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> PathBuf {
        if p.roots.is_empty() {
            return config.default_cwd.clone();
        }
        match Policy::with_base(self, config, p) {
            Ok(pol) => pol.effective_default_cwd(config, p),
            Err(_) => p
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
        }
    }
}

impl Policy {
    /// Pick the principal's effective default working directory using this already-constructed
    /// `Policy`: prefer `config.default_cwd` only when it resolves to an existing directory
    /// inside an authorized root and outside denied/protected paths; otherwise scan `p.roots`
    /// for the first permitted existing directory before falling back to `p.roots[0]`.
    pub fn effective_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> PathBuf {
        if p.roots.is_empty() {
            return config.default_cwd.clone();
        }
        let permitted = self
            .check_canonical(&config.default_cwd)
            .is_ok_and(|canon| canon.is_dir());
        if permitted {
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
        let canon = std::fs::canonicalize(root).unwrap();
        Self {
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
        let raw_roots = if p.roots.is_empty() {
            std::slice::from_ref(&config.default_cwd)
        } else {
            p.roots.as_slice()
        };
        if let Some((roots, display_roots)) = base
            .root_cache
            .lock()
            .expect("policy root cache")
            .get(raw_roots)
            .cloned()
        {
            return Ok(Self {
                roots,
                display_roots,
                denied: base.denied.clone(),
            });
        }
        let mut roots = Vec::with_capacity(raw_roots.len());
        let mut display_roots = Vec::with_capacity(raw_roots.len());
        for r in raw_roots {
            let norm = normalize(r)?;
            display_roots.push(clean_path(&norm));
            roots.push(Prefix::from_path(&norm));
        }
        let roots = Arc::new(roots);
        let display_roots = Arc::new(display_roots);
        {
            let mut cache = base.root_cache.lock().expect("policy root cache");
            if cache.len() >= 64 {
                cache.clear();
            }
            cache.insert(
                raw_roots.to_vec(),
                (Arc::clone(&roots), Arc::clone(&display_roots)),
            );
        }
        Ok(Self {
            roots,
            display_roots,
            denied: base.denied.clone(),
        })
    }
    pub fn is_root(&self, path: &Path) -> Result<bool> {
        let actual = normalize(path)?;
        let key = path_key(&actual);
        Ok(self.roots.iter().any(|root| root.exact == key))
    }
    pub fn check(&self, path: &Path) -> Result<()> {
        self.check_canonical(path).map(|_| ())
    }
    pub fn check_canonical(&self, path: &Path) -> Result<PathBuf> {
        let actual = normalize(path)?;
        let key = path_key(&actual);
        if self.denied.iter().any(|denied| denied.contains(&key)) {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Path is outside granted workspaces or belongs to protected executor data",
                "Choose a granted workspace path outside protected executor data.",
            ));
        }
        if !self.roots.iter().any(|root| root.contains(&key)) {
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
                    "Granted roots: [{granted}]. Use a path inside a granted root, or add a root via Web UI / `reach token roots`."
                ),
            ));
        }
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
        let leaf = path
            .file_name()
            .ok_or_else(|| Failure::invalid("Path must include a leaf file or directory name"))?;
        let parent = path
            .parent()
            .ok_or_else(|| Failure::invalid("Path must include a parent directory"))?;
        #[cfg(windows)]
        {
            let is_verbatim = matches!(
                path.components().next(),
                Some(Component::Prefix(p)) if p.kind().is_verbatim()
            );
            validate_windows_component(&leaf.to_string_lossy(), is_verbatim)?;
        }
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
        let key = path_key(&candidate);
        if self.denied.iter().any(|denied| denied.contains(&key)) {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Path is outside granted workspaces or belongs to protected executor data",
                "Choose a granted workspace path outside protected executor data.",
            ));
        }
        if !self.roots.iter().any(|root| root.contains(&key)) {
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
                    "Granted roots: [{granted}]. Use a path inside a granted root, or add a root via Web UI / `reach token roots`."
                ),
            ));
        }
        Ok(candidate)
    }
    /// True if any denied path lies strictly inside `canon_dir` (which has already passed `check_canonical`).
    /// When false, non-symlink descendants of `canon_dir` cannot hit any denied path or escape the root.
    pub fn has_denied_descendant(&self, canon_dir: &Path) -> bool {
        if self.denied.is_empty() {
            return false;
        }
        let dir = Prefix::from_path(canon_dir);
        self.denied
            .iter()
            .any(|d| d.exact == dir.exact || d.exact.starts_with(&dir.dir))
    }
    pub fn allows_walk(&self, path: &Path) -> bool {
        let key = path_key(path);
        self.roots.iter().any(|root| root.contains(&key))
            && !self.denied.iter().any(|denied| denied.contains(&key))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn test_policy(project: &Path, state: &Path, auth: &Path) -> Policy {
        let c = crate::Config {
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
        };
        Policy::new(&c, &crate::auth::Principal::full("a")).unwrap()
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
        let mut c = crate::Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            auth_file: auth,
            default_cwd: project.clone(),
            state_dir: state,
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![denied_dir.clone()],
            shell: Default::default(),
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
        };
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

        // NTFS Alternate Data Streams (`:`).
        assert!(validate_windows_component("file.txt:stream", false).is_err());
        assert!(validate_windows_component("file.txt::$DATA", false).is_err());
        assert!(validate_windows_component("file.txt:stream", true).is_err());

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
            "COM1",
            "com9",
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

        let make_cfg = |default_cwd: PathBuf| crate::Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            auth_file: state_dir.join("credentials.json"),
            default_cwd,
            state_dir: state_dir.clone(),
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![protected_b.clone()],
            shell: Default::default(),
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
        };
        let make_principal = |roots: Vec<PathBuf>| crate::auth::Principal {
            credential_id: "cred1".into(),
            id: "agent".into(),
            scopes: vec!["read".into()],
            roots,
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

        let cfg = crate::Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            auth_file: auth_file.clone(),
            default_cwd: workspace.clone(),
            state_dir,
            ssh: None,
            requests_per_minute: 240,
            admin: Some(crate::config::AdminConfig {
                listen: "127.0.0.1:2".parse().unwrap(),
                tickets_file: tickets_file.clone(),
            }),
            protected_paths: vec![],
            shell: Default::default(),
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
        };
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

        let cfg = crate::Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            auth_file: state_dir.join("credentials.json"),
            default_cwd: outside,
            state_dir,
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![denied_root.clone()],
            shell: Default::default(),
            exec_limits: Default::default(),
            durability: Default::default(),
            js_engine: Default::default(),
            default_max_output_tokens: None,
        };
        let base = BasePolicy::new(&cfg).unwrap();

        // roots[0] is denied, roots[1] is missing, roots[2] is a valid permitted directory.
        let p1 = crate::auth::Principal {
            credential_id: "c1".into(),
            id: "agent".into(),
            scopes: vec!["read".into()],
            roots: vec![denied_root.clone(), missing_root.clone(), good_root.clone()],
        };
        assert_eq!(base.effective_default_cwd(&cfg, &p1), good_root);

        // Policy::with_base fails when roots[0] is relative; BasePolicy fallback still scans
        // and skips denied/missing roots to pick good_root.
        let p2 = crate::auth::Principal {
            credential_id: "c2".into(),
            id: "agent".into(),
            scopes: vec!["read".into()],
            roots: vec![
                PathBuf::from("relative/not_allowed"),
                denied_root.clone(),
                missing_root.clone(),
                good_root.clone(),
            ],
        };
        assert!(Policy::with_base(&base, &cfg, &p2).is_err());
        assert_eq!(base.effective_default_cwd(&cfg, &p2), good_root);

        // If every root is invalid/missing, still falls back infallibly to roots[0].
        let p3 = crate::auth::Principal {
            credential_id: "c3".into(),
            id: "agent".into(),
            scopes: vec!["read".into()],
            roots: vec![missing_root.clone(), denied_root],
        };
        assert_eq!(base.effective_default_cwd(&cfg, &p3), missing_root);
    }
}
