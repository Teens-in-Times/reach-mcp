mod grep;

use grep::{compile_grep_spec, search_grep};

use super::cache::WorkspaceCache;
use super::cache::workspace::{
    CachedFileEntry, SearchTrust, TreeKey, TreeLookup, TreeRecord, normalize_path_key,
};
use super::{WireCwd, is_pruned_dir, resolve, wire_path_canonical_pre};
use crate::{
    error::{Code, Failure, Result},
    operation::{GlobArgs, GrepArgs},
    policy::Policy,
    util::is_false,
};
use globset::Glob;
use ignore::{DirEntry, ParallelVisitor, ParallelVisitorBuilder, WalkBuilder, WalkState};
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex, RwLock,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchMatch {
    pub path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub text: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_truncated: Option<bool>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snippet: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub enclosing_symbol: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub bytes: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mtime_unix: Option<u64>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SearchResult {
    pub root: PathBuf,
    pub matches: Vec<SearchMatch>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub file_hashes: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub truncated: bool,
    #[serde(default)]
    pub skipped: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub notice: Option<String>,
    #[serde(skip)]
    pub observed_hashes: Vec<(PathBuf, String)>,
}

pub enum Search<'a> {
    Glob(&'a GlobArgs),
    Grep(&'a GrepArgs),
}

impl Search<'_> {
    /// Execute a `Glob` or `Grep` search backed by an optional instance-scoped `WorkspaceCache`.
    pub fn execute_with_cache(
        self,
        cwd: &Path,
        policy: &Policy,
        workspace_cache: Option<&WorkspaceCache>,
        cancel: Option<&AtomicBool>,
    ) -> Result<SearchResult> {
        search_with_caches(cwd, self, policy, workspace_cache, None, cancel)
    }

    /// Execute a `Glob` or `Grep` search sharing both `WorkspaceCache` and `SnapshotCache` (`OutlineLru`).
    pub fn execute_with_caches(
        self,
        cwd: &Path,
        policy: &Policy,
        workspace_cache: Option<&WorkspaceCache>,
        snapshot_cache: Option<&super::cache::SnapshotCache>,
        cancel: Option<&AtomicBool>,
    ) -> Result<SearchResult> {
        search_with_caches(cwd, self, policy, workspace_cache, snapshot_cache, cancel)
    }
}

pub(super) const MAX_VISITED: usize = 200_000;
pub(super) const WALK_BUDGET_BASE: usize = 24_000;
pub(super) const WALK_BUDGET_MAX: usize = 256 * 1024;
pub(super) const WALK_GLOBAL_BYTE_CAP: usize = 1024 * 1024;
pub(super) const WALK_DEADLINE: Duration = Duration::from_secs(5);
pub(crate) const MAX_GREP_FILE_BYTES: u64 = 4 * 1024 * 1024;
pub(super) const MAX_SYMBOL_FILE_BYTES: usize = 512 * 1024;
pub(super) const BINARY_PROBE_BYTES: usize = 8 * 1024;
pub(super) const VISIT_BATCH: usize = 128;
pub(super) const MAX_FILE_HASHES: usize = 32;

/// Normalize relative search match paths to POSIX `/` so `matches[i].path` always matches
/// `file_hashes` keys and `Read`'s `rel_path` consistently across Windows and Unix.
#[cfg(windows)]
pub(super) fn posix_rel_path(path: &Path) -> PathBuf {
    let s = path.to_string_lossy();
    if s.contains('\\') && !s.starts_with(r"\\?\") {
        PathBuf::from(s.replace('\\', "/"))
    } else {
        path.to_owned()
    }
}

#[cfg(not(windows))]
pub(super) fn posix_rel_path(path: &Path) -> PathBuf {
    path.to_owned()
}

pub fn search(cwd: &Path, query: Search<'_>, policy: &Policy) -> Result<SearchResult> {
    search_with_cache(cwd, query, policy, None, None)
}

pub fn search_with_cache(
    cwd: &Path,
    query: Search<'_>,
    policy: &Policy,
    workspace_cache: Option<&WorkspaceCache>,
    cancel: Option<&AtomicBool>,
) -> Result<SearchResult> {
    search_with_caches(cwd, query, policy, workspace_cache, None, cancel)
}

pub fn search_with_caches(
    cwd: &Path,
    query: Search<'_>,
    policy: &Policy,
    workspace_cache: Option<&WorkspaceCache>,
    snapshot_cache: Option<&super::cache::SnapshotCache>,
    cancel: Option<&AtomicBool>,
) -> Result<SearchResult> {
    let (pattern, path, filter, max, grep) = match query {
        Search::Glob(a) => (
            &a.pattern,
            a.path.as_deref(),
            Some(a.pattern.as_str()),
            a.limit.map(|n| n.get() as usize).unwrap_or(200),
            None,
        ),
        Search::Grep(a) => (
            &a.pattern,
            a.path.as_deref(),
            a.glob.as_deref(),
            a.limit.map(|n| n.get() as usize).unwrap_or(200),
            Some(a),
        ),
    };
    if pattern.len() > 16384 {
        return Err(Failure::invalid("Pattern exceeds 16 KiB"));
    }
    let root = resolve(cwd, path.unwrap_or("."));
    let root = policy.check_canonical(&root)?;
    let no_denied = !policy.has_denied_descendant(&root);
    let glob = filter
        .map(|s| Glob::new(s).map(|g| g.compile_matcher()))
        .transpose()
        .map_err(|e| Failure::invalid(e.to_string()))?;
    let active_cache = workspace_cache.filter(|ws| ws.is_enabled());
    match grep {
        None => {
            let include_ignored = matches!(query, Search::Glob(a) if a.include_ignored);
            search_glob(
                cwd,
                &root,
                glob,
                max,
                include_ignored,
                policy,
                no_denied,
                active_cache,
                cancel,
            )
        }
        Some(a) => {
            let spec = compile_grep_spec(a, glob, max)?;
            search_grep(
                cwd,
                &root,
                spec,
                policy,
                no_denied,
                active_cache,
                snapshot_cache,
                cancel,
            )
        }
    }
}

pub(super) fn is_in_git_repo(root: &Path) -> bool {
    root.ancestors().any(|dir| dir.join(".git").exists())
}

pub(super) fn configure_walker(
    root: &Path,
    include_ignored: bool,
    policy: &Policy,
    no_denied: bool,
) -> WalkBuilder {
    let mut wb = WalkBuilder::new(root);
    wb.hidden(false).follow_links(false).git_global(false);
    if include_ignored {
        wb.ignore(false)
            .git_ignore(false)
            .git_exclude(false)
            .parents(false)
            .require_git(false);
    } else if is_in_git_repo(root) {
        wb.require_git(true);
    } else {
        wb.require_git(false).parents(false);
    }
    let pol = policy.clone();
    wb.filter_entry(move |e| {
        if !no_denied && !pol.allows_walk(e.path()) {
            return false;
        }
        if e.depth() > 0 && e.file_type().is_some_and(|t| t.is_dir()) {
            let name = e.file_name();
            if name == ".git" {
                return false;
            }
            if !include_ignored && is_pruned_dir(name.to_str().unwrap_or("")) {
                return false;
            }
        }
        true
    });
    wb
}

/// Choose single-threaded vs bounded parallel traversal so small directories never pay
/// thread-spawn overhead, while flat directories with many files still grep in parallel.
pub(super) fn choose_walk_threads(root: &Path, include_ignored: bool, is_grep: bool) -> usize {
    let Ok(rd) = fs::read_dir(root) else {
        return 1;
    };
    let mut subdirs = 0usize;
    let mut files = 0usize;
    for entry in rd.take(64).flatten() {
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() {
                if include_ignored || !is_pruned_dir(entry.file_name().to_str().unwrap_or("")) {
                    subdirs += 1;
                }
            } else if ft.is_file() {
                files += 1;
            }
            if subdirs >= 8 || (is_grep && files >= 32) {
                break;
            }
        }
    }
    let hw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    if is_grep {
        if subdirs == 0 && files < 32 {
            1
        } else {
            hw.clamp(2, 8)
        }
    } else if subdirs <= 6 {
        1
    } else {
        subdirs.min(6)
    }
}

/// Resolve a warm `TreeRecord` or elect one Singleflight leader to build and publish it.
/// Returns `None` for single-file roots, uncached/bypassed calls, cold `!no_denied` policies,
/// or cold walks that hit `MAX_VISITED`/deadline/cancellation.
pub(super) fn resolve_or_build_cached_tree(
    root: &Path,
    include_ignored: bool,
    policy: &Policy,
    no_denied: bool,
    ws: &WorkspaceCache,
    cancel: Option<&AtomicBool>,
) -> Option<(Arc<TreeRecord>, SearchTrust)> {
    if !ws.is_enabled() || !root.is_dir() {
        return None;
    }
    let trust = ws.prepare_search_root(root);
    let key = TreeKey {
        root: normalize_path_key(root, trust.case_sensitive),
        hidden: true,
        no_ignore: include_ignored,
        max_depth: None,
    };

    // If a principal has denied descendants under `root`, never populate the shared `TreeStore`
    // with a principal-filtered partial tree; only reuse an already-cached full tree (filtering
    // entries via `policy.allows_walk` at query time).
    if !no_denied {
        return ws.get_fresh_tree(&key, &trust).map(|rec| (rec, trust));
    }

    match ws.get_or_lead_tree(&key, &trust, cancel) {
        TreeLookup::Hit(rec) => Some((rec, trust)),
        TreeLookup::Bypass => None,
        TreeLookup::Lead(_guard) => {
            let token = ws.begin_watched_walk(root);
            let built = build_cold_tree_record(root, key, include_ignored, policy, token, cancel)?;
            let _ = ws.put_tree(token, Arc::clone(&built));
            Some((built, trust))
        }
    }
}

fn build_cold_tree_record(
    root: &Path,
    key: TreeKey,
    include_ignored: bool,
    policy: &Policy,
    token: super::cache::workspace::WalkToken,
    cancel: Option<&AtomicBool>,
) -> Option<Arc<TreeRecord>> {
    let deadline = Instant::now() + WALK_DEADLINE;
    let wb = configure_walker(root, include_ignored, policy, true);
    let mut entries: Vec<CachedFileEntry> = Vec::new();
    let mut skipped = 0usize;
    let mut visited = 0usize;
    #[cfg(not(windows))]
    let mut unix_snap = super::cache::workspace::watcher_unix::UnixTreeSnapshot::default();

    for item in wb.build() {
        visited += 1;
        if visited & 127 == 0
            && (visited >= MAX_VISITED
                || Instant::now() > deadline
                || cancel.is_some_and(|c| c.load(Ordering::Relaxed)))
        {
            return None;
        }
        let e = match item {
            Ok(e) => e,
            Err(_) => {
                skipped += 1;
                continue;
            }
        };
        let Some(ft) = e.file_type() else {
            continue;
        };
        if ft.is_dir() {
            #[cfg(not(windows))]
            {
                use super::cache::workspace::watcher_unix::{UnixDirStamp, UnixFileStamp};
                let ds = UnixDirStamp::from_path(e.path())?;
                unix_snap.dirs.push((e.path().to_path_buf(), ds));
                if !include_ignored {
                    let git_info = e.path().join(".git/info");
                    if let Some(info_ds) = UnixDirStamp::from_path(&git_info) {
                        unix_snap.dirs.push((git_info.clone(), info_ds));
                        let excl = git_info.join("exclude");
                        if let Some(fs_stamp) = UnixFileStamp::from_path(&excl) {
                            unix_snap.ignore_files.push((excl, fs_stamp));
                        }
                    }
                }
            }
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        #[cfg(not(windows))]
        if !include_ignored
            && e.file_name()
                .to_str()
                .is_some_and(|n| n == ".gitignore" || n == ".ignore")
            && let Some(fs_stamp) =
                super::cache::workspace::watcher_unix::UnixFileStamp::from_path(e.path())
        {
            unix_snap
                .ignore_files
                .push((e.path().to_path_buf(), fs_stamp));
        }

        let (bytes, mtime_unix) = match e.metadata() {
            Ok(meta) => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                (Some(meta.len()), mtime)
            }
            Err(_) => (None, None),
        };
        let rel = relative_path(root, e.path()).to_path_buf();
        entries.push(CachedFileEntry {
            abs_path: e.path().to_path_buf(),
            rel_path: rel,
            bytes,
            mtime_unix,
        });
    }

    entries.sort_unstable_by(|a, b| a.rel_path.cmp(&b.rel_path));
    Some(Arc::new(TreeRecord {
        key,
        root: root.to_path_buf(),
        entries: Arc::new(entries),
        skipped,
        dirty: Arc::new(AtomicBool::new(false)),
        meta_dirty: AtomicBool::new(false),
        watcher_id: token.watcher_id,
        watcher_epoch: token.walk_tree_epoch,
        trigram_index: RwLock::new(None),
        #[cfg(not(windows))]
        unix_snapshot: Some(unix_snap),
    }))
}

pub(super) struct WalkCommon {
    pub(super) root: PathBuf,
    pub(super) wire_cwd: WireCwd,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    pub(super) deadline: Instant,
    pub(super) visited: AtomicUsize,
    skipped: AtomicUsize,
    overflow: AtomicBool,
    matches: Mutex<Vec<SearchMatch>>,
}

pub(super) fn relative_path<'a>(root: &Path, entry_path: &'a Path) -> &'a Path {
    let relative = entry_path.strip_prefix(root).unwrap_or(entry_path);
    if relative.as_os_str().is_empty() {
        entry_path.file_name().map(Path::new).unwrap_or(relative)
    } else {
        relative
    }
}

pub(super) enum PreparedEntry {
    File(Box<DirEntry>),
    Control(WalkState),
    LimitHit,
}

pub(super) fn prepare_file_entry(
    common: &WalkCommon,
    local_visited: &mut usize,
    entry: std::result::Result<DirEntry, ignore::Error>,
) -> PreparedEntry {
    let e = match entry {
        Ok(e) => e,
        Err(_) => {
            common.skipped.fetch_add(1, Ordering::Relaxed);
            return PreparedEntry::Control(WalkState::Continue);
        }
    };
    let ft = e.file_type();
    *local_visited += 1;
    if *local_visited >= VISIT_BATCH {
        let batch = *local_visited;
        *local_visited = 0;
        if common.visited.fetch_add(batch, Ordering::Relaxed) + batch >= MAX_VISITED
            || Instant::now() > common.deadline
        {
            return PreparedEntry::LimitHit;
        }
    }
    if !ft.is_some_and(|t| t.is_file()) {
        return PreparedEntry::Control(WalkState::Continue);
    }
    let relative = relative_path(&common.root, e.path());
    if common.glob.as_ref().is_some_and(|g| !g.is_match(relative)) {
        return PreparedEntry::Control(WalkState::Continue);
    }
    PreparedEntry::File(Box::new(e))
}

struct GlobJob {
    common: WalkCommon,
}
impl GlobJob {
    fn stop(&self) -> WalkState {
        self.common.overflow.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}
struct GlobThread<'job> {
    job: &'job GlobJob,
    local: Vec<SearchMatch>,
    local_visited: usize,
}
impl Drop for GlobThread<'_> {
    fn drop(&mut self) {
        if !self.local.is_empty()
            && let Ok(mut guard) = self.job.common.matches.lock()
        {
            guard.append(&mut self.local);
        }
    }
}
impl GlobThread<'_> {
    fn visit_entry(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        let e = match prepare_file_entry(&job.common, &mut self.local_visited, entry) {
            PreparedEntry::File(e) => e,
            PreparedEntry::Control(state) => return state,
            PreparedEntry::LimitHit => return job.stop(),
        };
        let out_path = posix_rel_path(&wire_path_canonical_pre(&job.common.wire_cwd, e.path()));
        let (bytes, mtime_unix) = match e.metadata() {
            Ok(meta) => {
                let mtime = meta
                    .modified()
                    .ok()
                    .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                    .map(|d| d.as_secs());
                (Some(meta.len()), mtime)
            }
            Err(_) => (None, None),
        };
        self.local.push(SearchMatch {
            path: out_path,
            line: None,
            text: None,
            line_truncated: None,
            snippet: None,
            enclosing_symbol: None,
            bytes,
            mtime_unix,
        });
        WalkState::Continue
    }
}
impl ParallelVisitor for GlobThread<'_> {
    fn visit(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        self.visit_entry(entry)
    }
}
struct GlobBuilder<'job>(&'job GlobJob);
impl<'s> ParallelVisitorBuilder<'s> for GlobBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(GlobThread {
            job: self.0,
            local: Vec::new(),
            local_visited: 0,
        })
    }
}

#[allow(clippy::too_many_arguments)]
fn search_glob(
    cwd: &Path,
    root: &Path,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    include_ignored: bool,
    policy: &Policy,
    no_denied: bool,
    workspace_cache: Option<&WorkspaceCache>,
    cancel: Option<&AtomicBool>,
) -> Result<SearchResult> {
    if let Some(ws) = workspace_cache
        && let Some((rec, trust)) =
            resolve_or_build_cached_tree(root, include_ignored, policy, no_denied, ws, cancel)
    {
        return search_glob_from_tree(
            cwd,
            root,
            glob.as_ref(),
            max,
            policy,
            no_denied,
            &rec,
            &trust,
        );
    }

    let job = GlobJob {
        common: WalkCommon {
            root: root.to_owned(),
            wire_cwd: WireCwd::new(cwd),
            glob,
            max,
            deadline: Instant::now() + WALK_DEADLINE,
            visited: AtomicUsize::new(0),
            skipped: AtomicUsize::new(0),
            overflow: AtomicBool::new(false),
            matches: Mutex::new(Vec::new()),
        },
    };
    let threads = choose_walk_threads(root, include_ignored, false);
    let mut wb = configure_walker(root, include_ignored, policy, no_denied);
    if threads <= 1 {
        let mut visitor = GlobThread {
            job: &job,
            local: Vec::new(),
            local_visited: 0,
        };
        for entry in wb.build() {
            if matches!(visitor.visit_entry(entry), WalkState::Quit) {
                break;
            }
        }
        drop(visitor);
    } else {
        wb.threads(threads);
        wb.build_parallel().visit(&mut GlobBuilder(&job));
    }
    let matches = job.common.matches.into_inner().map_err(|_| {
        Failure::new(
            Code::Internal,
            "Parallel glob worker panicked while merging results",
            "Retry the search operation.",
        )
    })?;
    let overflow = job.common.overflow.load(Ordering::Relaxed);
    let skipped = job.common.skipped.load(Ordering::Relaxed);
    Ok(finalize_glob_matches(root, matches, max, overflow, skipped))
}

#[allow(clippy::too_many_arguments)]
fn search_glob_from_tree(
    cwd: &Path,
    root: &Path,
    glob: Option<&globset::GlobMatcher>,
    max: usize,
    policy: &Policy,
    no_denied: bool,
    rec: &TreeRecord,
    trust: &SearchTrust,
) -> Result<SearchResult> {
    let wire_cwd = WireCwd::new(cwd);
    let deadline = Instant::now() + WALK_DEADLINE;
    let refresh_meta = trust.verified_watcher.is_none() || rec.meta_dirty.load(Ordering::Acquire);
    let mut matches = Vec::new();
    let mut overflow = false;

    for (idx, entry) in rec.entries.iter().enumerate() {
        if idx & 1023 == 0 && (idx >= MAX_VISITED || Instant::now() > deadline) {
            overflow = true;
            break;
        }
        if !no_denied && !policy.allows_walk(&entry.abs_path) {
            continue;
        }
        if glob.is_some_and(|g| !g.is_match(&entry.rel_path)) {
            continue;
        }
        let (bytes, mtime_unix) = if refresh_meta {
            match fs::symlink_metadata(&entry.abs_path) {
                Ok(meta) if meta.file_type().is_file() => {
                    let mtime = meta
                        .modified()
                        .ok()
                        .and_then(|t| t.duration_since(std::time::UNIX_EPOCH).ok())
                        .map(|d| d.as_secs());
                    (Some(meta.len()), mtime)
                }
                _ => continue,
            }
        } else {
            (entry.bytes, entry.mtime_unix)
        };
        let out_path = posix_rel_path(&wire_path_canonical_pre(&wire_cwd, &entry.abs_path));
        matches.push(SearchMatch {
            path: out_path,
            line: None,
            text: None,
            line_truncated: None,
            snippet: None,
            enclosing_symbol: None,
            bytes,
            mtime_unix,
        });
    }
    Ok(finalize_glob_matches(
        root,
        matches,
        max,
        overflow,
        rec.skipped,
    ))
}

fn finalize_glob_matches(
    root: &Path,
    mut matches: Vec<SearchMatch>,
    max: usize,
    mut truncated: bool,
    skipped: usize,
) -> SearchResult {
    matches.sort_unstable_by(|a, b| {
        b.mtime_unix
            .cmp(&a.mtime_unix)
            .then_with(|| a.path.cmp(&b.path))
    });
    // Scale output byte budget with caller's explicit `limit` (capped at 256 KiB) so
    // `limit: 2000` is not artificially truncated at ~240 paths.
    let mut budget = WALK_BUDGET_BASE
        .max(max.saturating_mul(160))
        .min(WALK_BUDGET_MAX);
    let mut kept = Vec::with_capacity(matches.len().min(max));
    for m in matches {
        let size = m.path.as_os_str().len() + 16;
        if kept.len() >= max || size > budget {
            truncated = true;
            break;
        }
        budget -= size;
        kept.push(m);
    }
    SearchResult {
        root: crate::util::clean_path(root),
        matches: kept,
        file_hashes: BTreeMap::new(),
        truncated,
        skipped,
        notice: None,
        observed_hashes: Vec::new(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{auth::Principal, config::Config, types::PathMode};

    #[test]
    fn glob_include_ignored_unlocks_gitignore_but_still_skips_dot_git_dir() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path();
        fs::write(root.join(".gitignore"), ".env\n").unwrap();
        fs::write(root.join(".env"), "SECRET=1\n").unwrap();
        fs::write(root.join("main.rs"), "fn main() {}\n").unwrap();
        fs::create_dir_all(root.join(".git/objects/ab")).unwrap();
        fs::write(root.join(".git/config"), "[core]\n").unwrap();
        fs::write(root.join(".git/objects/ab/cd"), "blob").unwrap();

        let state = tempfile::tempdir().unwrap();
        let auth = state.path().join("credentials.json");
        fs::write(&auth, "{}").unwrap();
        let cfg = Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            default_cwd: root.to_path_buf(),
            shell: Default::default(),
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: vec![],
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: (state.path().to_path_buf()).clone(),
            config_file: Default::default(),
            auth_file: auth,
            state_dir: state.path().to_path_buf(),
            tickets_file: (state.path().to_path_buf()).join("login-tickets.json"),
        };
        let mut p = Principal::full("tester");
        p.path_mode = PathMode::Allow;
        p.roots = vec![root.to_path_buf()];
        let policy = Policy::new(&cfg, &p).unwrap();

        let args: GlobArgs = serde_json::from_value(serde_json::json!({
            "pattern": "**/*",
            "include_ignored": true
        }))
        .unwrap();
        let res = search(root, Search::Glob(&args), &policy).unwrap();
        let paths: Vec<String> = res
            .matches
            .iter()
            .map(|m| m.path.to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(
            paths.iter().any(|p| p.ends_with(".env")),
            "include_ignored should include .gitignore'd .env: {paths:?}"
        );
        assert!(
            paths.iter().any(|p| p.ends_with("main.rs")),
            "expected main.rs: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.contains(".git/")),
            "include_ignored must still prune .git/ internal metadata: {paths:?}"
        );
    }

    #[test]
    fn non_git_root_ignores_ancestor_gitignore_but_respects_local() {
        let outer = tempfile::tempdir().unwrap();
        let inner = outer.path().join("project");
        fs::create_dir_all(&inner).unwrap();
        // Ancestor .gitignore would hide *.log if parents(true) leaked upward.
        fs::write(outer.path().join(".gitignore"), "*.log\n").unwrap();
        fs::write(inner.join(".gitignore"), "*.tmp\n").unwrap();
        fs::write(inner.join("app.log"), "ok\n").unwrap();
        fs::write(inner.join("cache.tmp"), "skip\n").unwrap();
        fs::write(inner.join("main.rs"), "fn main() {}\n").unwrap();

        let state = tempfile::tempdir().unwrap();
        let auth = state.path().join("credentials.json");
        fs::write(&auth, "{}").unwrap();
        let cfg = Config {
            listen: "127.0.0.1:1".parse().unwrap(),
            default_cwd: inner.clone(),
            shell: Default::default(),
            mode: Default::default(),
            tool_surface: Default::default(),
            host_label: None,
            allowed_hosts: vec![],
            protected_paths: vec![],
            admin_listen: None,
            advanced: crate::config::AdvancedConfig {
                requests_per_minute: 240,
                durability: Default::default(),
                protect_sensitive_paths: true,
                ..crate::config::AdvancedConfig::default()
            },
            home_dir: (state.path().to_path_buf()).clone(),
            config_file: Default::default(),
            auth_file: auth,
            state_dir: state.path().to_path_buf(),
            tickets_file: (state.path().to_path_buf()).join("login-tickets.json"),
        };
        let mut p = Principal::full("tester");
        p.path_mode = PathMode::Allow;
        p.roots = vec![inner.clone()];
        let policy = Policy::new(&cfg, &p).unwrap();

        let args: GlobArgs = serde_json::from_value(serde_json::json!({
            "pattern": "**/*"
        }))
        .unwrap();
        let res = search(&inner, Search::Glob(&args), &policy).unwrap();
        let paths: Vec<String> = res
            .matches
            .iter()
            .map(|m| m.path.to_string_lossy().replace('\\', "/"))
            .collect();
        assert!(
            paths.iter().any(|p| p.ends_with("app.log")),
            "non-git walk must ignore ancestor .gitignore: {paths:?}"
        );
        assert!(
            !paths.iter().any(|p| p.ends_with("cache.tmp")),
            "non-git walk must still respect local .gitignore: {paths:?}"
        );
    }
}
