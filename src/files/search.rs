use super::{PRUNED_DIRECTORIES, resolve};
use crate::{
    changes,
    error::{Failure, Result},
    operation::{GlobArgs, GrepArgs},
    policy::Policy,
    util::{is_false, truncate_chars},
};
use globset::Glob;
use ignore::{DirEntry, ParallelVisitor, ParallelVisitorBuilder, WalkBuilder, WalkState};
use regex::RegexBuilder;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs,
    path::{Path, PathBuf},
    sync::{
        Mutex,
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub before: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub after: Vec<String>,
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
}
pub enum Search<'a> {
    Glob(&'a GlobArgs),
    Grep(&'a GrepArgs),
}
const MAX_VISITED: usize = 200_000;
const WALK_BUDGET: usize = 24000;
const WALK_DEADLINE: Duration = Duration::from_secs(5);

pub fn search(cwd: &Path, query: Search<'_>, policy: &Policy) -> Result<SearchResult> {
    let (pattern, path, filter, max, grep, files_only) = match query {
        Search::Glob(a) => (
            &a.pattern,
            a.path.as_deref(),
            Some(a.pattern.as_str()),
            a.limit.map(|n| n.get() as usize).unwrap_or(200),
            None,
            false,
        ),
        Search::Grep(a) => (
            &a.pattern,
            a.path.as_deref(),
            a.glob.as_deref(),
            a.limit.map(|n| n.get() as usize).unwrap_or(200),
            Some(a),
            a.files_only,
        ),
    };
    if pattern.len() > 16384 {
        return Err(Failure::invalid("Pattern exceeds 16 KiB"));
    }
    let root = resolve(cwd, path.unwrap_or("."));
    policy.check(&root)?;
    let root = fs::canonicalize(root)?;
    let glob = filter
        .map(|s| Glob::new(s).map(|g| g.compile_matcher()))
        .transpose()
        .map_err(|e| Failure::invalid(e.to_string()))?;
    match grep {
        None => {
            let include_ignored = matches!(query, Search::Glob(a) if a.include_ignored);
            search_glob(&root, glob, max, include_ignored, policy)
        }
        Some(a) => {
            let pattern = if a.fixed_strings {
                regex::escape(pattern)
            } else {
                pattern.clone()
            };
            let regex = RegexBuilder::new(&pattern)
                .case_insensitive(a.case_insensitive)
                .size_limit(2 * 1024 * 1024)
                .build()
                .map_err(|e| Failure::invalid(e.to_string()))?;
            search_grep(
                &root,
                glob,
                regex,
                max,
                files_only,
                a.include_ignored,
                a.context.map(|n| n.get() as usize).unwrap_or(0),
                a.max_per_file.map(|n| n.get() as usize),
                policy,
            )
        }
    }
}

fn configure_walker(root: &Path, include_ignored: bool) -> WalkBuilder {
    let mut wb = WalkBuilder::new(root);
    wb.hidden(false)
        .follow_links(false)
        .require_git(false)
        .git_global(false);
    if include_ignored {
        wb.ignore(false)
            .git_ignore(false)
            .git_exclude(false)
            .parents(false);
    }
    wb
}

struct GlobJob {
    root: PathBuf,
    policy: Policy,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    include_ignored: bool,
    deadline: Instant,
    visited: AtomicUsize,
    skipped: AtomicUsize,
    overflow: AtomicBool,
    matches: Mutex<Vec<SearchMatch>>,
}
impl GlobJob {
    fn stop(&self) -> WalkState {
        self.overflow.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}
struct GlobThread<'job> {
    job: &'job GlobJob,
    local: Vec<SearchMatch>,
}
impl Drop for GlobThread<'_> {
    fn drop(&mut self) {
        if !self.local.is_empty() {
            self.job
                .matches
                .lock()
                .expect("glob merge")
                .append(&mut self.local);
        }
    }
}
impl ParallelVisitor for GlobThread<'_> {
    fn visit(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        let e = match entry {
            Ok(e) => e,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        if !job.policy.allows_walk(e.path()) {
            return WalkState::Skip;
        }
        if !job.include_ignored
            && e.depth() > 0
            && e.file_type().is_some_and(|t| t.is_dir())
            && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or(""))
        {
            return WalkState::Skip;
        }
        if job.visited.fetch_add(1, Ordering::Relaxed) >= MAX_VISITED
            || Instant::now() > job.deadline
        {
            return job.stop();
        }
        if !e.file_type().is_some_and(|t| t.is_file()) {
            return WalkState::Continue;
        }
        let relative = e.path().strip_prefix(&job.root).unwrap_or(e.path());
        let relative = if relative.as_os_str().is_empty() {
            e.path().file_name().map(Path::new).unwrap_or(relative)
        } else {
            relative
        };
        if job.glob.as_ref().is_some_and(|g| !g.is_match(relative)) {
            return WalkState::Continue;
        }
        if self.local.len() >= job.max {
            return job.stop();
        }
        self.local.push(SearchMatch {
            path: relative.to_owned(),
            line: None,
            text: None,
            line_truncated: None,
            before: Vec::new(),
            after: Vec::new(),
        });
        WalkState::Continue
    }
}
struct GlobBuilder<'job>(&'job GlobJob);
impl<'s> ParallelVisitorBuilder<'s> for GlobBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(GlobThread {
            job: self.0,
            local: Vec::new(),
        })
    }
}
fn search_glob(
    root: &Path,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    include_ignored: bool,
    policy: &Policy,
) -> Result<SearchResult> {
    let job = GlobJob {
        root: root.to_owned(),
        policy: policy.clone(),
        glob,
        max,
        include_ignored,
        deadline: Instant::now() + WALK_DEADLINE,
        visited: AtomicUsize::new(0),
        skipped: AtomicUsize::new(0),
        overflow: AtomicBool::new(false),
        matches: Mutex::new(Vec::new()),
    };
    configure_walker(root, include_ignored)
        .build_parallel()
        .visit(&mut GlobBuilder(&job));
    let mut matches = job.matches.into_inner().expect("glob merge");
    matches.sort_by(|a, b| a.path.cmp(&b.path));
    let mut truncated = job.overflow.load(Ordering::Relaxed);
    let mut budget = WALK_BUDGET;
    let mut kept = Vec::with_capacity(matches.len().min(max));
    for m in matches {
        let size = m.path.as_os_str().len() + 64;
        if kept.len() >= max || size > budget {
            truncated = true;
            break;
        }
        budget -= size;
        kept.push(m);
    }
    Ok(SearchResult {
        root: crate::policy::clean_path(root),
        matches: kept,
        file_hashes: BTreeMap::new(),
        truncated,
        skipped: job.skipped.load(Ordering::Relaxed),
    })
}

/// Shared, immutable inputs plus the atomic tallies every walk thread updates.
struct GrepJob {
    root: PathBuf,
    policy: Policy,
    glob: Option<globset::GlobMatcher>,
    regex: regex::Regex,
    files_only: bool,
    include_ignored: bool,
    context: usize,
    max_per_file: Option<usize>,
    max: usize,
    deadline: Instant,
    visited: AtomicUsize,
    skipped: AtomicUsize,
    overflow: AtomicBool,
    matches: Mutex<Vec<SearchMatch>>,
    hashes: Mutex<BTreeMap<String, String>>,
}
impl GrepJob {
    fn stop(&self) -> WalkState {
        self.overflow.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}
/// Each walk thread collects locally and merges on drop, so the lock is never
/// held while scanning files.
const MAX_FILE_HASHES: usize = 32;

struct GrepThread<'job> {
    job: &'job GrepJob,
    local: Vec<SearchMatch>,
    local_hashes: BTreeMap<String, String>,
}
impl GrepThread<'_> {
    /// Keep at most `MAX_FILE_HASHES` lexicographically smallest forward-slash keys so parallel
    /// merges are 100% deterministic regardless of filesystem walk order.
    fn record_hash(&mut self, relative: &Path, bytes: &[u8]) {
        let key = relative.to_string_lossy().replace('\\', "/");
        if self.local_hashes.contains_key(&key) {
            return;
        }
        if self.local_hashes.len() >= MAX_FILE_HASHES {
            if let Some(last) = self.local_hashes.keys().next_back()
                && key.as_str() >= last.as_str()
            {
                return;
            }
            self.local_hashes.pop_last();
        }
        let full = super::hash(bytes);
        self.local_hashes
            .insert(key, changes::short_hash(&full).to_owned());
    }
}
impl Drop for GrepThread<'_> {
    fn drop(&mut self) {
        if !self.local.is_empty() {
            self.job
                .matches
                .lock()
                .expect("grep merge")
                .append(&mut self.local);
        }
        if !self.local_hashes.is_empty() {
            let mut dst = self.job.hashes.lock().expect("grep hash merge");
            for (k, v) in std::mem::take(&mut self.local_hashes) {
                dst.entry(k).or_insert(v);
            }
        }
    }
}
impl ParallelVisitor for GrepThread<'_> {
    fn visit(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        let e = match entry {
            Ok(e) => e,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        // Mirror the sequential filter: prune denied paths and vendored trees.
        if !job.policy.allows_walk(e.path()) {
            return WalkState::Skip;
        }
        if !job.include_ignored
            && e.depth() > 0
            && e.file_type().is_some_and(|t| t.is_dir())
            && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or(""))
        {
            return WalkState::Skip;
        }
        if job.visited.fetch_add(1, Ordering::Relaxed) >= MAX_VISITED
            || Instant::now() > job.deadline
        {
            return job.stop();
        }
        if !e.file_type().is_some_and(|t| t.is_file()) {
            return WalkState::Continue;
        }
        let relative = e.path().strip_prefix(&job.root).unwrap_or(e.path());
        let relative = if relative.as_os_str().is_empty() {
            e.path().file_name().map(Path::new).unwrap_or(relative)
        } else {
            relative
        };
        if job.glob.as_ref().is_some_and(|g| !g.is_match(relative)) {
            return WalkState::Continue;
        }
        if e.metadata().map_or(true, |m| m.len() > 4 * 1024 * 1024) {
            job.skipped.fetch_add(1, Ordering::Relaxed);
            return WalkState::Continue;
        }
        let bytes = match changes::bytes(e.path()) {
            Ok(Some(b)) => b,
            _ => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        let text = match changes::text(&bytes) {
            Ok(t) => t,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        let body = text.strip_prefix('\u{feff}').unwrap_or(text);
        // Fast whole-buffer SIMD prefilter: skip line splitting for the ~99% of files without a match.
        if !job.regex.is_match(body) {
            return WalkState::Continue;
        }
        if job.files_only {
            if self.local.len() >= job.max {
                return job.stop();
            }
            self.local.push(SearchMatch {
                path: relative.to_owned(),
                line: None,
                text: None,
                line_truncated: None,
                before: Vec::new(),
                after: Vec::new(),
            });
            self.record_hash(relative, &bytes);
            return WalkState::Continue;
        }
        let mut file_hits = 0usize;
        let mut stopped = false;
        if job.context > 0 {
            let all_lines: Vec<&str> = body.lines().collect();
            for (i, line) in all_lines.iter().enumerate() {
                if i % 1024 == 0 && Instant::now() > job.deadline {
                    stopped = true;
                    break;
                }
                if !job.regex.is_match(line) {
                    continue;
                }
                if job.max_per_file.is_some_and(|cap| file_hits >= cap) {
                    job.overflow.store(true, Ordering::Relaxed);
                    break;
                }
                if self.local.len() >= job.max {
                    stopped = true;
                    break;
                }
                file_hits += 1;
                let (shown, line_truncated) = truncate_chars(line, 1500);
                let b_start = i.saturating_sub(job.context);
                let a_end = (i + 1 + job.context).min(all_lines.len());
                let before = all_lines[b_start..i]
                    .iter()
                    .map(|l| truncate_chars(l, 500).0)
                    .collect();
                let after = all_lines[(i + 1)..a_end]
                    .iter()
                    .map(|l| truncate_chars(l, 500).0)
                    .collect();
                self.local.push(SearchMatch {
                    path: relative.to_owned(),
                    line: Some(i + 1),
                    text: Some(shown),
                    line_truncated: line_truncated.then_some(true),
                    before,
                    after,
                });
            }
        } else {
            for (i, line) in body.lines().enumerate() {
                if i % 1024 == 0 && Instant::now() > job.deadline {
                    stopped = true;
                    break;
                }
                if !job.regex.is_match(line) {
                    continue;
                }
                if job.max_per_file.is_some_and(|cap| file_hits >= cap) {
                    job.overflow.store(true, Ordering::Relaxed);
                    break;
                }
                if self.local.len() >= job.max {
                    stopped = true;
                    break;
                }
                file_hits += 1;
                let (shown, line_truncated) = truncate_chars(line, 1500);
                self.local.push(SearchMatch {
                    path: relative.to_owned(),
                    line: Some(i + 1),
                    text: Some(shown),
                    line_truncated: line_truncated.then_some(true),
                    before: Vec::new(),
                    after: Vec::new(),
                });
            }
        }
        if file_hits > 0 {
            self.record_hash(relative, &bytes);
        }
        if stopped {
            job.stop()
        } else {
            WalkState::Continue
        }
    }
}
struct GrepBuilder<'job>(&'job GrepJob);
impl<'s> ParallelVisitorBuilder<'s> for GrepBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(GrepThread {
            job: self.0,
            local: Vec::new(),
            local_hashes: BTreeMap::new(),
        })
    }
}
#[allow(clippy::too_many_arguments)]
fn search_grep(
    root: &Path,
    glob: Option<globset::GlobMatcher>,
    regex: regex::Regex,
    max: usize,
    files_only: bool,
    include_ignored: bool,
    context: usize,
    max_per_file: Option<usize>,
    policy: &Policy,
) -> Result<SearchResult> {
    let job = GrepJob {
        root: root.to_owned(),
        policy: policy.clone(),
        glob,
        regex,
        files_only,
        include_ignored,
        context,
        max_per_file,
        max,
        deadline: Instant::now() + WALK_DEADLINE,
        visited: AtomicUsize::new(0),
        skipped: AtomicUsize::new(0),
        overflow: AtomicBool::new(false),
        matches: Mutex::new(Vec::new()),
        hashes: Mutex::new(BTreeMap::new()),
    };
    configure_walker(root, include_ignored)
        .build_parallel()
        .visit(&mut GrepBuilder(&job));
    let mut matches = job.matches.into_inner().expect("grep merge");
    // Parallel collection replaces sequential walk order with a deterministic one:
    // sort, then apply the global cap and byte budget exactly once.
    matches.sort_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
    let mut truncated = job.overflow.load(Ordering::Relaxed);
    let mut budget = WALK_BUDGET;
    let mut kept = Vec::with_capacity(matches.len().min(max));
    for m in matches {
        let ctx_bytes: usize = m
            .before
            .iter()
            .chain(m.after.iter())
            .map(|s| s.len() + 8)
            .sum();
        let size =
            m.path.as_os_str().len() + m.text.as_ref().map_or(0, String::len) + ctx_bytes + 128;
        if kept.len() >= max || size > budget {
            truncated = true;
            break;
        }
        budget -= size;
        kept.push(m);
    }
    let mut all_hashes = job.hashes.into_inner().expect("grep hash merge");
    let mut file_hashes = BTreeMap::new();
    for m in &kept {
        if file_hashes.len() >= MAX_FILE_HASHES {
            break;
        }
        let key = m.path.to_string_lossy().replace('\\', "/");
        if let Some(h) = all_hashes.remove(&key) {
            file_hashes.insert(key, h);
        }
    }
    Ok(SearchResult {
        root: crate::policy::clean_path(root),
        matches: kept,
        file_hashes,
        truncated,
        skipped: job.skipped.load(Ordering::Relaxed),
    })
}
