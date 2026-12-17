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
    fs::{self, File},
    io::Read,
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
const MAX_GREP_FILE_BYTES: u64 = 4 * 1024 * 1024;
const VISIT_BATCH: usize = 128;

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
    let root = policy.check_canonical(&root)?;
    let no_denied = !policy.has_denied_descendant(&root);
    let glob = filter
        .map(|s| Glob::new(s).map(|g| g.compile_matcher()))
        .transpose()
        .map_err(|e| Failure::invalid(e.to_string()))?;
    match grep {
        None => {
            let include_ignored = matches!(query, Search::Glob(a) if a.include_ignored);
            search_glob(&root, glob, max, include_ignored, policy, no_denied)
        }
        Some(a) => {
            let effective_pattern = if a.fixed_strings {
                regex::escape(pattern)
            } else {
                pattern.clone()
            };
            let regex = RegexBuilder::new(&effective_pattern)
                .case_insensitive(a.case_insensitive)
                .size_limit(2 * 1024 * 1024)
                .build()
                .map_err(|e| Failure::invalid(e.to_string()))?;
            let jump_safe = a.fixed_strings
                || (!pattern.contains('^')
                    && !pattern.contains('$')
                    && !pattern.contains("\\A")
                    && !pattern.contains("\\z")
                    && !pattern.contains("\\Z")
                    && !pattern.contains("\\n")
                    && !pattern.contains('\n')
                    && !pattern.contains("(?s)"));
            search_grep(
                &root,
                glob,
                regex,
                jump_safe,
                max,
                files_only,
                a.include_ignored,
                a.context.map(|n| n.get() as usize).unwrap_or(0),
                a.max_per_file.map(|n| n.get() as usize),
                policy,
                no_denied,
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

/// Choose single-threaded vs bounded parallel traversal so small directories never pay
/// thread-spawn overhead, while flat directories with many files still grep in parallel.
fn choose_walk_threads(root: &Path, include_ignored: bool, is_grep: bool) -> usize {
    let Ok(rd) = fs::read_dir(root) else {
        return 1;
    };
    let mut subdirs = 0usize;
    let mut files = 0usize;
    for entry in rd.take(64).flatten() {
        if let Ok(ft) = entry.file_type() {
            if ft.is_dir() {
                if include_ignored
                    || !PRUNED_DIRECTORIES.contains(&entry.file_name().to_str().unwrap_or(""))
                {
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

struct GlobJob {
    root: PathBuf,
    policy: Policy,
    no_denied: bool,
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
    local_visited: usize,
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
impl GlobThread<'_> {
    fn visit_entry(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        let e = match entry {
            Ok(e) => e,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        if !job.no_denied && !job.policy.allows_walk(e.path()) {
            return WalkState::Skip;
        }
        let ft = e.file_type();
        if !job.include_ignored
            && e.depth() > 0
            && ft.is_some_and(|t| t.is_dir())
            && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or(""))
        {
            return WalkState::Skip;
        }
        self.local_visited += 1;
        if self.local_visited >= VISIT_BATCH {
            let batch = self.local_visited;
            self.local_visited = 0;
            if job.visited.fetch_add(batch, Ordering::Relaxed) + batch >= MAX_VISITED
                || Instant::now() > job.deadline
            {
                return job.stop();
            }
        }
        if !ft.is_some_and(|t| t.is_file()) {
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
fn search_glob(
    root: &Path,
    glob: Option<globset::GlobMatcher>,
    max: usize,
    include_ignored: bool,
    policy: &Policy,
    no_denied: bool,
) -> Result<SearchResult> {
    let job = GlobJob {
        root: root.to_owned(),
        policy: policy.clone(),
        no_denied,
        glob,
        max,
        include_ignored,
        deadline: Instant::now() + WALK_DEADLINE,
        visited: AtomicUsize::new(0),
        skipped: AtomicUsize::new(0),
        overflow: AtomicBool::new(false),
        matches: Mutex::new(Vec::new()),
    };
    let threads = choose_walk_threads(root, include_ignored, false);
    if threads <= 1 {
        let mut visitor = GlobThread {
            job: &job,
            local: Vec::new(),
            local_visited: 0,
        };
        let mut wb = configure_walker(root, include_ignored);
        let pol = policy.clone();
        wb.filter_entry(move |e| {
            if !no_denied && !pol.allows_walk(e.path()) {
                return false;
            }
            if !include_ignored
                && e.depth() > 0
                && e.file_type().is_some_and(|t| t.is_dir())
                && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or(""))
            {
                return false;
            }
            true
        });
        for entry in wb.build() {
            if matches!(visitor.visit_entry(entry), WalkState::Quit) {
                break;
            }
        }
        drop(visitor);
    } else {
        let mut wb = configure_walker(root, include_ignored);
        wb.threads(threads);
        wb.build_parallel().visit(&mut GlobBuilder(&job));
    }
    let mut matches = job.matches.into_inner().expect("glob merge");
    matches.sort_unstable_by(|a, b| a.path.cmp(&b.path));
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
    no_denied: bool,
    glob: Option<globset::GlobMatcher>,
    regex: regex::Regex,
    jump_safe: bool,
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
const MAX_FILE_HASHES: usize = 32;

struct GrepThread<'job> {
    job: &'job GrepJob,
    local: Vec<SearchMatch>,
    local_hashes: BTreeMap<String, String>,
    scratch: Vec<u8>,
    local_visited: usize,
}
fn record_hash_into(hashes: &mut BTreeMap<String, String>, relative: &Path, bytes: &[u8]) {
    let key = relative.to_string_lossy().replace('\\', "/");
    if hashes.contains_key(&key) {
        return;
    }
    if hashes.len() >= MAX_FILE_HASHES {
        if let Some(last) = hashes.keys().next_back()
            && key.as_str() >= last.as_str()
        {
            return;
        }
        hashes.pop_last();
    }
    let full = super::hash(bytes);
    hashes.insert(key, changes::short_hash(&full).to_owned());
}

impl GrepThread<'_> {
    fn read_file_into_scratch(&mut self, entry: &DirEntry) -> bool {
        let hint_len = entry.metadata().ok().map(|m| m.len());
        if hint_len.is_some_and(|l| l > MAX_GREP_FILE_BYTES) {
            return false;
        }
        let Ok(mut f) = File::open(entry.path()) else {
            return false;
        };
        self.scratch.clear();
        let target = match hint_len {
            Some(l) if (l as usize) < 64 * 1024 => (l as usize + 1).max(4096),
            Some(l) => (l as usize + 1).min(MAX_GREP_FILE_BYTES as usize + 1),
            None => {
                let Ok(meta) = f.metadata() else {
                    return false;
                };
                if meta.len() > MAX_GREP_FILE_BYTES {
                    return false;
                }
                (meta.len() as usize + 1).min(MAX_GREP_FILE_BYTES as usize + 1)
            }
        };
        if self.scratch.capacity() < target {
            self.scratch.reserve(target - self.scratch.len());
        }
        // Single-syscall read fast path: when `hint_len` comes from cached directory metadata
        // (zero extra syscall on Windows) and `read` returns exact `hint_len < target`, we
        // avoid the redundant second 0-byte EOF `ReadFile` syscall per file.
        self.scratch.resize(target, 0);
        let mut total = 0usize;
        while total < target {
            match f.read(&mut self.scratch[total..target]) {
                Ok(0) => {
                    self.scratch.truncate(total);
                    return (total as u64) <= MAX_GREP_FILE_BYTES;
                }
                Ok(n) => {
                    total += n;
                    if hint_len.is_some_and(|h| total == h as usize && total < target) {
                        self.scratch.truncate(total);
                        return true;
                    }
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return false,
            }
        }
        if f.take((MAX_GREP_FILE_BYTES + 1).saturating_sub(total as u64))
            .read_to_end(&mut self.scratch)
            .is_err()
        {
            return false;
        }
        (self.scratch.len() as u64) <= MAX_GREP_FILE_BYTES
    }

    fn visit_entry(&mut self, entry: std::result::Result<DirEntry, ignore::Error>) -> WalkState {
        let job = self.job;
        let e = match entry {
            Ok(e) => e,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        if !job.no_denied && !job.policy.allows_walk(e.path()) {
            return WalkState::Skip;
        }
        let ft = e.file_type();
        if !job.include_ignored
            && e.depth() > 0
            && ft.is_some_and(|t| t.is_dir())
            && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or(""))
        {
            return WalkState::Skip;
        }
        self.local_visited += 1;
        if self.local_visited >= VISIT_BATCH {
            let batch = self.local_visited;
            self.local_visited = 0;
            if job.visited.fetch_add(batch, Ordering::Relaxed) + batch >= MAX_VISITED
                || Instant::now() > job.deadline
            {
                return job.stop();
            }
        }
        if !ft.is_some_and(|t| t.is_file()) {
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
        if !self.read_file_into_scratch(&e) {
            job.skipped.fetch_add(1, Ordering::Relaxed);
            return WalkState::Continue;
        }
        let text = match changes::text(&self.scratch) {
            Ok(t) => t,
            Err(_) => {
                job.skipped.fetch_add(1, Ordering::Relaxed);
                return WalkState::Continue;
            }
        };
        let body = text.strip_prefix('\u{feff}').unwrap_or(text);
        let first_match = job.regex.find(body);
        let Some(first) = first_match else {
            return WalkState::Continue;
        };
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
            record_hash_into(&mut self.local_hashes, relative, &self.scratch);
            return WalkState::Continue;
        }

        let mut file_hits = 0usize;
        let mut stopped = false;
        if job.context > 0 {
            let all_lines: Vec<&str> = body.lines().collect();
            for (i, line) in all_lines.iter().enumerate() {
                if i & 4095 == 0 && Instant::now() > job.deadline {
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
        } else if job.jump_safe {
            // Fast SIMD jump directly from match to match, counting newlines only between hits.
            let body_bytes = body.as_bytes();
            let mut cursor_byte = 0usize;
            let mut cursor_line = 1usize;
            let mut cur_match = Some(first);
            let mut checks = 0usize;
            while let Some(m) = cur_match {
                checks += 1;
                if checks & 1023 == 0 && Instant::now() > job.deadline {
                    stopped = true;
                    break;
                }
                let m_start = m.start();
                let line_start = memchr::memrchr(b'\n', &body_bytes[cursor_byte..m_start])
                    .map_or(cursor_byte, |rel| cursor_byte + rel + 1);
                cursor_line +=
                    memchr::memchr_iter(b'\n', &body_bytes[cursor_byte..line_start]).count();
                let line_end_nl = memchr::memchr(b'\n', &body_bytes[m_start..])
                    .map_or(body_bytes.len(), |rel| m_start + rel);
                let line_end = if line_end_nl > line_start && body_bytes[line_end_nl - 1] == b'\r' {
                    line_end_nl - 1
                } else {
                    line_end_nl
                };
                if job.max_per_file.is_some_and(|cap| file_hits >= cap) {
                    job.overflow.store(true, Ordering::Relaxed);
                    break;
                }
                if self.local.len() >= job.max {
                    stopped = true;
                    break;
                }
                file_hits += 1;
                let line_str = &body[line_start..line_end];
                let (shown, line_truncated) = truncate_chars(line_str, 1500);
                self.local.push(SearchMatch {
                    path: relative.to_owned(),
                    line: Some(cursor_line),
                    text: Some(shown),
                    line_truncated: line_truncated.then_some(true),
                    before: Vec::new(),
                    after: Vec::new(),
                });
                if line_end_nl >= body_bytes.len() {
                    break;
                }
                cursor_byte = line_end_nl + 1;
                cursor_line += 1;
                cur_match = job.regex.find_at(body, cursor_byte);
            }
        } else {
            for (i, line) in body.lines().enumerate() {
                if i & 4095 == 0 && Instant::now() > job.deadline {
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
            record_hash_into(&mut self.local_hashes, relative, &self.scratch);
        }
        // Cap scratch buffer growth so one 4 MiB file doesn't pin memory across the rest of the walk.
        if self.scratch.capacity() > 256 * 1024 {
            self.scratch = Vec::with_capacity(64 * 1024);
        }
        if stopped {
            job.stop()
        } else {
            WalkState::Continue
        }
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
        self.visit_entry(entry)
    }
}
struct GrepBuilder<'job>(&'job GrepJob);
impl<'s> ParallelVisitorBuilder<'s> for GrepBuilder<'s> {
    fn build(&mut self) -> Box<dyn ParallelVisitor + 's> {
        Box::new(GrepThread {
            job: self.0,
            local: Vec::new(),
            local_hashes: BTreeMap::new(),
            scratch: Vec::with_capacity(64 * 1024),
            local_visited: 0,
        })
    }
}
#[allow(clippy::too_many_arguments)]
fn search_grep(
    root: &Path,
    glob: Option<globset::GlobMatcher>,
    regex: regex::Regex,
    jump_safe: bool,
    max: usize,
    files_only: bool,
    include_ignored: bool,
    context: usize,
    max_per_file: Option<usize>,
    policy: &Policy,
    no_denied: bool,
) -> Result<SearchResult> {
    let job = GrepJob {
        root: root.to_owned(),
        policy: policy.clone(),
        no_denied,
        glob,
        regex,
        jump_safe,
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
    let threads = choose_walk_threads(root, include_ignored, true);
    if threads <= 1 {
        let mut visitor = GrepThread {
            job: &job,
            local: Vec::new(),
            local_hashes: BTreeMap::new(),
            scratch: Vec::with_capacity(64 * 1024),
            local_visited: 0,
        };
        let mut wb = configure_walker(root, include_ignored);
        let pol = policy.clone();
        wb.filter_entry(move |e| {
            if !no_denied && !pol.allows_walk(e.path()) {
                return false;
            }
            if !include_ignored
                && e.depth() > 0
                && e.file_type().is_some_and(|t| t.is_dir())
                && PRUNED_DIRECTORIES.contains(&e.file_name().to_str().unwrap_or(""))
            {
                return false;
            }
            true
        });
        for entry in wb.build() {
            if matches!(visitor.visit_entry(entry), WalkState::Quit) {
                break;
            }
        }
        drop(visitor);
    } else {
        let mut wb = configure_walker(root, include_ignored);
        wb.threads(threads);
        wb.build_parallel().visit(&mut GrepBuilder(&job));
    }
    let mut matches = job.matches.into_inner().expect("grep merge");
    // Parallel collection replaces sequential walk order with a deterministic one:
    // sort, then apply the global cap and byte budget exactly once.
    matches.sort_unstable_by(|a, b| a.path.cmp(&b.path).then(a.line.cmp(&b.line)));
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
