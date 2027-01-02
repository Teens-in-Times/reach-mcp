//! Core `BasePolicy` cache and `Policy` path-access enforcement rules.
use std::{
    path::{Component, Path, PathBuf},
    sync::{Arc, RwLock},
};

const MAX_POLICY_CACHE_ENTRIES: usize = 128;

use crate::error::{Code, Failure, Result};

#[cfg(windows)]
use super::windows::{
    is_verbatim_path, reject_windows_device_namespace, validate_windows_component,
};
use super::{
    clean_path, is_symlink_or_reparse, normalize,
    path_key::{
        CURRENT_EXE_PATHS, POLICY_HOOK_DENIED_PREFIX, Prefix, exe_denied_paths, path_key,
        sensitive_mutation_rule, sensitive_read_rule,
    },
};

type PolicyCacheKey = (
    crate::types::PathMode,
    Vec<PathBuf>,
    Vec<PathBuf>,
    bool,
    bool,
);
type CachedPolicy = (
    Arc<Vec<Prefix>>,
    Arc<Vec<PathBuf>>,
    Arc<Vec<Prefix>>,
    bool,
    bool,
);

/// Returns `true` iff every component of `path` exists on disk, contains no `.` or `..` segments,
/// and is neither a symlink nor a Windows reparse point. Only entries satisfying this invariant
/// across both `raw_roots` and `raw_denied` are cached in `BasePolicy::root_cache`, preventing
/// stale cache hits when a symlink is retargeted or created at a previously missing component.
fn path_is_existing_without_symlinks(path: &Path) -> bool {
    if !path.is_absolute() {
        return false;
    }
    let mut cur = PathBuf::new();
    let mut saw_root = false;
    for comp in path.components() {
        match comp {
            Component::Prefix(_) | Component::RootDir => {
                cur.push(comp.as_os_str());
                saw_root = true;
            }
            Component::Normal(part) => {
                cur.push(part);
                match std::fs::symlink_metadata(&cur) {
                    Ok(meta) if !is_symlink_or_reparse(&meta) => {}
                    _ => return false,
                }
            }
            Component::CurDir | Component::ParentDir => return false,
        }
    }
    saw_root
}

/// Pre-normalized, immutable denied-path set + bounded per-credential policy cache owned by a `Hand`.
#[derive(Clone)]
pub struct BasePolicy {
    pub(super) denied: Arc<Vec<Prefix>>,
    root_cache: Arc<RwLock<hashlink::LruCache<PolicyCacheKey, CachedPolicy>>>,
    protect_sensitive_paths: bool,
    protect_sensitive_reads: bool,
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
            root_cache: Arc::new(RwLock::new(hashlink::LruCache::new(
                MAX_POLICY_CACHE_ENTRIES,
            ))),
            protect_sensitive_paths: config.advanced.protect_sensitive_paths,
            protect_sensitive_reads: config.advanced.protect_sensitive_reads,
        })
    }

    pub fn invalidate_roots(&self) {
        crate::util::rwlock_write_or_recover(&self.root_cache).clear();
    }

    #[cfg(test)]
    pub(crate) fn cached_entry_count(&self) -> usize {
        crate::util::rwlock_read_or_recover(&self.root_cache).len()
    }
}

/// Compiled path access policy for a single principal request.
#[derive(Clone)]
pub struct Policy {
    path_mode: crate::types::PathMode,
    roots: Arc<Vec<Prefix>>,
    display_roots: Arc<Vec<PathBuf>>,
    denied: Arc<Vec<Prefix>>,
    protect_sensitive_paths: bool,
    protect_sensitive_reads: bool,
}

impl Policy {
    #[cfg(test)]
    pub fn unrestricted_for_test(root: &Path) -> Self {
        let canon = std::fs::canonicalize(root).expect("canonicalize test root");
        Self {
            path_mode: crate::types::PathMode::Allow,
            display_roots: Arc::new(vec![clean_path(&canon)]),
            roots: Arc::new(vec![Prefix::from_path(&canon)]),
            denied: Arc::new(vec![]),
            protect_sensitive_paths: true,
            protect_sensitive_reads: false,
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
        let protect_sensitive_paths = base.protect_sensitive_paths;
        let protect_sensitive_reads = base.protect_sensitive_reads;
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
        let cacheable = raw_roots
            .iter()
            .all(|r| path_is_existing_without_symlinks(r))
            && raw_denied
                .iter()
                .all(|d| path_is_existing_without_symlinks(d));
        let cache_key = cacheable.then(|| {
            (
                path_mode,
                raw_roots.to_vec(),
                raw_denied.to_vec(),
                protect_sensitive_paths,
                protect_sensitive_reads,
            )
        });
        if let Some(key) = cache_key.as_ref()
            && let Some((
                roots,
                display_roots,
                denied,
                cached_protect_sensitive,
                cached_protect_reads,
            )) = crate::util::rwlock_read_or_recover(&base.root_cache)
                .peek(key)
                .cloned()
        {
            return Ok(Self {
                path_mode,
                roots,
                display_roots,
                denied,
                protect_sensitive_paths: cached_protect_sensitive,
                protect_sensitive_reads: cached_protect_reads,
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
        if let Some(key) = cache_key {
            let mut cache = crate::util::rwlock_write_or_recover(&base.root_cache);
            cache.insert(
                key,
                (
                    Arc::clone(&roots),
                    Arc::clone(&display_roots),
                    Arc::clone(&denied),
                    protect_sensitive_paths,
                    protect_sensitive_reads,
                ),
            );
        }
        Ok(Self {
            path_mode,
            roots,
            display_roots,
            denied,
            protect_sensitive_paths,
            protect_sensitive_reads,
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
        if self.protect_sensitive_reads
            && let Some(rule) = sensitive_read_rule(path)
        {
            return Err(Failure::new(
                Code::PermissionDenied,
                format!("Access denied to sensitive credential path ({rule})"),
                "Refusing to expose sensitive credentials while advanced.protect_sensitive_reads is enabled.",
            ));
        }
        Ok(())
    }

    pub fn check(&self, path: &Path) -> Result<()> {
        self.check_canonical(path).map(|_| ())
    }

    fn check_mask_candidate(&self, candidate: &Path) -> Option<Failure> {
        if let Err(denied) = self.check_normalized_access(candidate) {
            return Some(denied);
        }
        if candidate
            .components()
            .any(|c| matches!(c, Component::ParentDir))
        {
            return None;
        }
        // Canonicalize the deepest existing ancestor so Windows 8.3 short paths (e.g. `RUNNER~1`)
        // and symlinked prefixes (e.g. macOS `/var` -> `/private/var`) still match canonicalized
        // roots and denied paths.
        for anc in candidate.ancestors() {
            if let Ok(canon_anc) = std::fs::canonicalize(anc) {
                let resolved = match candidate.strip_prefix(anc) {
                    Ok(suffix) if !suffix.as_os_str().is_empty() => canon_anc.join(suffix),
                    _ => canon_anc,
                };
                if let Err(denied) = self.check_normalized_access(&resolved) {
                    return Some(denied);
                }
                break;
            }
        }
        None
    }

    fn mask_normalize_error(&self, path: &Path) -> Option<Failure> {
        if !path.is_absolute() {
            return None;
        }
        if !path.components().any(|c| matches!(c, Component::ParentDir)) {
            return self.check_mask_candidate(path);
        }
        // Check lexical prefixes before each `..` and the full raw path so `<denied>/<entry>/../x`
        // (and paths outside roots) return an identical PermissionDenied without ever allowing `Ok`.
        let mut raw_prefix = PathBuf::new();
        let mut folded = PathBuf::new();
        for comp in path.components() {
            match comp {
                Component::ParentDir => {
                    if let Some(denied) = self.check_mask_candidate(&raw_prefix) {
                        return Some(denied);
                    }
                    if let Some(denied) = self.check_mask_candidate(&folded) {
                        return Some(denied);
                    }
                    raw_prefix.push(comp.as_os_str());
                    folded.pop();
                }
                Component::CurDir => {
                    raw_prefix.push(comp.as_os_str());
                }
                other => {
                    raw_prefix.push(other.as_os_str());
                    folded.push(other.as_os_str());
                }
            }
        }
        self.check_mask_candidate(&folded)
            .or_else(|| self.check_mask_candidate(path))
    }

    pub fn check_canonical(&self, path: &Path) -> Result<PathBuf> {
        match normalize(path) {
            Ok(actual) => {
                self.check_normalized_access(&actual)?;
                Ok(actual)
            }
            Err(err) => {
                if let Some(denied) = self.mask_normalize_error(path) {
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
        self.check_normalized_access(&candidate)?;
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
        if self.protect_sensitive_reads {
            return true;
        }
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
        if !in_roots || self.denied.iter().any(|denied| denied.contains(&key)) {
            return false;
        }
        if self.protect_sensitive_reads && sensitive_read_rule(path).is_some() {
            return false;
        }
        true
    }
}
