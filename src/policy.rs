use crate::error::{Code, Failure, Result};
use std::{
    collections::HashSet,
    path::{Component, Path, PathBuf},
    sync::{Arc, LazyLock},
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
    roots: Vec<Prefix>,
    display_roots: Vec<PathBuf>,
    denied: Arc<Vec<Prefix>>,
}

/// Strip Windows verbatim path prefixes (`\\?\` and `\\?\UNC\`) for clean wire/display paths
/// while preserving long paths (>= 248 chars) or paths with trailing spaces/dots verbatim.
pub fn clean_path(path: &Path) -> PathBuf {
    #[cfg(windows)]
    {
        let s = path.to_string_lossy();
        if let Some(unc) = s.strip_prefix(r"\\?\UNC\") {
            return PathBuf::from(format!(r"\\{unc}"));
        }
        if let Some(rest) = s.strip_prefix(r"\\?\")
            && rest.len() < 248
            && rest.as_bytes().get(1) == Some(&b':')
            && !rest
                .split('\\')
                .any(|seg| seg.ends_with(' ') || (seg.ends_with('.') && seg != "." && seg != ".."))
        {
            return PathBuf::from(rest);
        }
    }
    path.to_path_buf()
}

fn normalize(path: &Path) -> Result<PathBuf> {
    if !path.is_absolute() {
        return Err(Failure::invalid("Filesystem path must be absolute"));
    }
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                if !clean.pop() {
                    return Err(Failure::invalid("Path escapes its root"));
                }
            }
            _ => clean.push(part.as_os_str()),
        }
    }
    let mut ancestor = clean.as_path();
    let mut suffix = Vec::new();
    while !ancestor.exists() {
        suffix.push(
            ancestor
                .file_name()
                .ok_or_else(|| Failure::invalid("Cannot resolve path"))?
                .to_owned(),
        );
        ancestor = ancestor
            .parent()
            .ok_or_else(|| Failure::invalid("Missing path ancestor"))?;
    }
    let mut result = std::fs::canonicalize(ancestor)?;
    for part in suffix.into_iter().rev() {
        result.push(part);
    }
    Ok(result)
}

fn path_key(path: &Path) -> String {
    if cfg!(windows) {
        let s = path.to_string_lossy();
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
    } else {
        path.to_string_lossy().into_owned()
    }
}

/// Canonical deduplication key for configured workspace roots (shared by CLI and admin API).
pub fn root_key(path: &Path) -> String {
    let canonical = std::fs::canonicalize(path).unwrap_or_else(|_| path.to_path_buf());
    let key = path_key(&canonical);
    if cfg!(windows) {
        if key.len() > 3 {
            key.trim_end_matches('\\').to_owned()
        } else {
            key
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

/// Pre-normalized, immutable denied-path set owned by a `Hand` instance (no global mutable cache).
#[derive(Clone)]
pub struct BasePolicy {
    denied: Arc<Vec<Prefix>>,
}
impl BasePolicy {
    pub fn new(config: &crate::Config) -> Result<Self> {
        let mut denied = vec![config.auth_file.clone(), config.state_dir.clone()];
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
        }
        let prefixes = Arc::new(
            denied
                .iter()
                .map(|p| normalize(p).map(|n| Prefix::from_path(&n)))
                .collect::<Result<Vec<_>>>()?,
        );
        Ok(Self { denied: prefixes })
    }
}

impl Policy {
    #[cfg(test)]
    pub fn unrestricted_for_test(root: &Path) -> Self {
        let canon = std::fs::canonicalize(root).unwrap();
        Self {
            display_roots: vec![clean_path(&canon)],
            roots: vec![Prefix::from_path(&canon)],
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
        let mut roots = Vec::with_capacity(raw_roots.len());
        let mut display_roots = Vec::with_capacity(raw_roots.len());
        for r in raw_roots {
            let norm = normalize(r)?;
            display_roots.push(clean_path(&norm));
            roots.push(Prefix::from_path(&norm));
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
        Ok(())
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
    #[test]
    fn workspace_and_secret_paths_cannot_be_reached_by_parent_components() {
        let d = tempfile::tempdir().unwrap();
        let project = d.path().join("project");
        std::fs::create_dir(&project).unwrap();
        let state = d.path().join("private");
        std::fs::create_dir(&state).unwrap();
        let auth = state.join("credentials.json");
        std::fs::write(&auth, b"{}").unwrap();
        let c = crate::Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            auth_file: auth.clone(),
            default_cwd: project.clone(),
            state_dir: state,
            ssh: None,
            requests_per_minute: 240,
            admin: None,
            protected_paths: vec![],
            shell: Default::default(),
            exec_limits: Default::default(),
        };
        let p = Policy::new(&c, &crate::auth::Principal::full("a")).unwrap();
        assert!(p.check(&project.join("new/file")).is_ok());
        assert!(
            p.check(&project.join("../private/credentials.json"))
                .is_err()
        );
        assert!(p.check(&auth).is_err());
    }
}
