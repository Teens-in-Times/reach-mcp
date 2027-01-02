use super::post::{finalize_matches, match_byte_cost};
use super::spec::GrepSpec;
use crate::files::WireCwd;
use crate::files::cache::WorkspaceCache;
use crate::files::cache::workspace::{CachedFileEntry, SearchTrust};
use crate::files::search::{
    SearchMatch, SearchResult, WALK_BUDGET_BASE, WALK_BUDGET_MAX, WALK_DEADLINE,
    WALK_GLOBAL_BYTE_CAP, WalkCommon, choose_walk_threads, configure_walker,
    resolve_or_build_cached_tree,
};
use crate::{
    error::{Code, Failure, Result},
    policy::Policy,
    util::truncate_chars_cow,
};
use ignore::{DirEntry, ParallelVisitor, ParallelVisitorBuilder, WalkState};
use memchr::memmem;
use std::{
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
    },
    time::Instant,
};

const CACHED_TREE_CHUNK: usize = 32;
const LOCAL_FLUSH_BYTES: usize = 4 * 1024;
const LOCAL_FLUSH_MATCHES: usize = 16;

pub(super) struct GrepJob {
    pub(super) common: WalkCommon,
    pub(super) regex: regex::bytes::Regex,
    pub(super) literal: Option<memmem::Finder<'static>>,
    pub(super) jump_safe: bool,
    pub(super) skip_prefilter: bool,
    pub(super) files_only: bool,
    pub(super) include_symbols: bool,
    pub(super) context: usize,
    pub(super) max_per_file: Option<usize>,
    pub(super) kind_mask: u8,
    pub(super) thread_byte_budget: usize,
    pub(super) global_byte_budget: usize,
    pub(super) shared_bytes: AtomicUsize,
    pub(super) shared_matches: AtomicUsize,
    pub(super) stop_walk: AtomicBool,
    pub(super) workspace_cache: Option<WorkspaceCache>,
    pub(super) search_trust: SearchTrust,
}

impl GrepJob {
    pub(super) fn stop(&self) -> WalkState {
        self.common.overflow.store(true, Ordering::Relaxed);
        self.stop_walk.store(true, Ordering::Relaxed);
        WalkState::Quit
    }
}

pub(super) enum HitAction {
    Continue,
    FileCapReached,
    StopWalk,
}

pub(super) struct GrepThread<'job> {
    pub(super) job: &'job GrepJob,
    pub(super) local: Vec<SearchMatch>,
    pub(super) local_bytes: usize,
    /// Thread-local accumulated byte delta not yet flushed to `job.shared_bytes` (`PERF-07`).
    unflushed_bytes: usize,
    /// Thread-local accumulated match delta not yet flushed to `job.shared_matches` (`PERF-07`).
    unflushed_matches: usize,
    pub(super) scratch: Vec<u8>,
    pub(super) local_visited: usize,
}

impl<'job> GrepThread<'job> {
    fn new(job: &'job GrepJob) -> Self {
        Self {
            job,
            local: Vec::new(),
            local_bytes: 0,
            unflushed_bytes: 0,
            unflushed_matches: 0,
            scratch: Vec::new(),
            local_visited: 0,
        }
    }

    #[inline]
    pub(super) fn find_first(&self, body: &[u8]) -> Option<usize> {
        if let Some(ref finder) = self.job.literal {
            finder.find(body)
        } else {
            self.job.regex.find(body).map(|m| m.start())
        }
    }

    #[inline]
    pub(super) fn find_from(&self, body: &[u8], start: usize) -> Option<usize> {
        if let Some(ref finder) = self.job.literal {
            finder.find(&body[start..]).map(|rel| start + rel)
        } else {
            self.job.regex.find_at(body, start).map(|m| m.start())
        }
    }

    #[inline]
    pub(super) fn is_line_match(&self, line: &[u8]) -> bool {
        if let Some(ref finder) = self.job.literal {
            finder.find(line).is_some()
        } else {
            self.job.regex.is_match(line)
        }
    }

    #[inline]
    pub(super) fn should_abort_scan(&self, counter: usize) -> bool {
        counter & 1023 == 0
            && (self.job.stop_walk.load(Ordering::Relaxed)
                || Instant::now() > self.job.common.deadline)
    }

    /// Publish already-accepted thread-local byte/match deltas to global atomics unconditionally
    /// so `shared_bytes` / `shared_matches` always stay in exact lockstep with `self.local`.
    fn flush_local_counters(&mut self) {
        let bytes = self.unflushed_bytes;
        let matches = self.unflushed_matches;
        self.unflushed_bytes = 0;
        self.unflushed_matches = 0;
        if bytes > 0 {
            self.job.shared_bytes.fetch_add(bytes, Ordering::Relaxed);
        }
        if matches > 0 {
            self.job
                .shared_matches
                .fetch_add(matches, Ordering::Relaxed);
        }
    }

    /// Account for extra post-match bytes (e.g. inline `enclosing_symbol` or `[lossy decode]`).
    /// Returns `true` if the thread or global byte budget has been exhausted.
    pub(super) fn add_extra_bytes(&mut self, extra_bytes: usize) -> bool {
        if extra_bytes == 0 {
            return false;
        }
        self.local_bytes = self.local_bytes.saturating_add(extra_bytes);
        self.unflushed_bytes = self.unflushed_bytes.saturating_add(extra_bytes);
        if self.unflushed_bytes >= LOCAL_FLUSH_BYTES {
            let b = self.unflushed_bytes;
            let m = self.unflushed_matches;
            self.unflushed_bytes = 0;
            self.unflushed_matches = 0;
            let prev = self.job.shared_bytes.fetch_add(b, Ordering::Relaxed);
            if m > 0 {
                self.job.shared_matches.fetch_add(m, Ordering::Relaxed);
            }
            return self.local_bytes >= self.job.thread_byte_budget
                || prev.saturating_add(b) >= self.job.global_byte_budget;
        }
        self.local_bytes >= self.job.thread_byte_budget
            || self
                .job
                .shared_bytes
                .load(Ordering::Relaxed)
                .saturating_add(self.unflushed_bytes)
                >= self.job.global_byte_budget
    }

    pub(super) fn unrecord_match(&mut self, removed: SearchMatch) {
        let cost = match_byte_cost(&removed);
        self.local_bytes = self.local_bytes.saturating_sub(cost);
        if self.unflushed_bytes >= cost {
            self.unflushed_bytes -= cost;
        } else {
            let rem = cost - self.unflushed_bytes;
            self.unflushed_bytes = 0;
            self.job.shared_bytes.fetch_sub(rem, Ordering::Relaxed);
        }
        if self.unflushed_matches >= 1 {
            self.unflushed_matches -= 1;
        } else {
            self.job.shared_matches.fetch_sub(1, Ordering::Relaxed);
        }
    }

    pub(super) fn record_match(&mut self, m: SearchMatch) -> bool {
        let job = self.job;
        let cost = match_byte_cost(&m);
        let first_match = self.local.is_empty() && job.shared_matches.load(Ordering::Relaxed) == 0;
        if !first_match {
            if self.local_bytes.saturating_add(cost) > job.thread_byte_budget {
                return false;
            }
            let projected_unflushed = self.unflushed_bytes.saturating_add(cost);
            let approx_global = job
                .shared_bytes
                .load(Ordering::Relaxed)
                .saturating_add(projected_unflushed);
            if approx_global > job.global_byte_budget {
                // Publish already-accepted matches in `self.local` before testing `cost` precisely.
                self.flush_local_counters();
                let prev = job.shared_bytes.fetch_add(cost, Ordering::Relaxed);
                if prev.saturating_add(cost) > job.global_byte_budget {
                    job.shared_bytes.fetch_sub(cost, Ordering::Relaxed);
                    return false;
                }
                self.local_bytes = self.local_bytes.saturating_add(cost);
                job.shared_matches.fetch_add(1, Ordering::Relaxed);
                self.local.push(m);
                return true;
            }
        } else {
            // Publish the first global match immediately so other workers see `shared_matches > 0`.
            job.shared_bytes.fetch_add(cost, Ordering::Relaxed);
            job.shared_matches.fetch_add(1, Ordering::Relaxed);
            self.local_bytes = self.local_bytes.saturating_add(cost);
            self.local.push(m);
            return true;
        }

        self.local_bytes = self.local_bytes.saturating_add(cost);
        self.unflushed_bytes = self.unflushed_bytes.saturating_add(cost);
        self.unflushed_matches += 1;
        if self.unflushed_bytes >= LOCAL_FLUSH_BYTES
            || self.unflushed_matches >= LOCAL_FLUSH_MATCHES
        {
            let b = self.unflushed_bytes;
            let mc = self.unflushed_matches;
            self.unflushed_bytes = 0;
            self.unflushed_matches = 0;
            let prev = job.shared_bytes.fetch_add(b, Ordering::Relaxed);
            if prev.saturating_add(b) > job.global_byte_budget {
                // Keep previously accepted matches in `self.local`, roll back only `cost` of `m`.
                let prior_m = mc - 1;
                job.shared_bytes.fetch_sub(cost, Ordering::Relaxed);
                if prior_m > 0 {
                    job.shared_matches.fetch_add(prior_m, Ordering::Relaxed);
                }
                self.local_bytes = self.local_bytes.saturating_sub(cost);
                return false;
            }
            job.shared_matches.fetch_add(mc, Ordering::Relaxed);
        }
        self.local.push(m);
        true
    }

    pub(super) fn record_line_hit(
        &mut self,
        rel_path: &Path,
        line_no: usize,
        line: &str,
        file_hits: &mut usize,
    ) -> HitAction {
        if self.job.kind_mask == 0 {
            if self.job.max_per_file.is_some_and(|cap| *file_hits >= cap) {
                self.job.common.overflow.store(true, Ordering::Relaxed);
                return HitAction::FileCapReached;
            }
            if self.local.len() >= self.job.common.max {
                return HitAction::StopWalk;
            }
        }
        *file_hits += 1;
        let (shown, line_truncated) = truncate_chars_cow(line, 1500);
        let m = SearchMatch {
            path: rel_path.to_path_buf(),
            line: Some(line_no),
            text: Some(shown.into_owned()),
            line_truncated: line_truncated.then_some(true),
            snippet: None,
            enclosing_symbol: None,
            bytes: None,
            mtime_unix: None,
        };
        if !self.record_match(m) {
            return HitAction::StopWalk;
        }
        HitAction::Continue
    }
}

impl Drop for GrepThread<'_> {
    fn drop(&mut self) {
        if self.unflushed_bytes > 0 {
            self.job
                .shared_bytes
                .fetch_add(self.unflushed_bytes, Ordering::Relaxed);
            self.unflushed_bytes = 0;
        }
        if self.unflushed_matches > 0 {
            self.job
                .shared_matches
                .fetch_add(self.unflushed_matches, Ordering::Relaxed);
            self.unflushed_matches = 0;
        }
        if self.local_visited > 0 {
            self.job
                .common
                .visited
                .fetch_add(self.local_visited, Ordering::Relaxed);
            self.local_visited = 0;
        }
        if !self.local.is_empty()
            && let Ok(mut guard) = self.job.common.matches.lock()
        {
            guard.append(&mut self.local);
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
        Box::new(GrepThread::new(self.0))
    }
}

fn scan_cached_tree_entries(
    job: &GrepJob,
    entries: &[CachedFileEntry],
    policy: &Policy,
    no_denied: bool,
    cancel: Option<&AtomicBool>,
) {
    if entries.is_empty() {
        return;
    }
    let hw = std::thread::available_parallelism()
        .map(|n| n.get())
        .unwrap_or(4);
    let workers = if entries.len() < 32 {
        1
    } else {
        hw.clamp(2, 8).min(entries.len().div_ceil(16))
    };
    if workers <= 1 {
        let mut visitor = GrepThread::new(job);
        for entry in entries {
            if matches!(
                visitor.visit_cached_entry(entry, policy, no_denied, cancel),
                WalkState::Quit
            ) {
                break;
            }
        }
    } else {
        let cursor = AtomicUsize::new(0);
        std::thread::scope(|s| {
            for _ in 0..workers {
                s.spawn(|| {
                    let mut visitor = GrepThread::new(job);
                    loop {
                        if job.stop_walk.load(Ordering::Relaxed) {
                            break;
                        }
                        let start = cursor.fetch_add(CACHED_TREE_CHUNK, Ordering::Relaxed);
                        if start >= entries.len() {
                            break;
                        }
                        let end = (start + CACHED_TREE_CHUNK).min(entries.len());
                        for entry in &entries[start..end] {
                            if matches!(
                                visitor.visit_cached_entry(entry, policy, no_denied, cancel),
                                WalkState::Quit
                            ) {
                                return;
                            }
                        }
                    }
                });
            }
        });
    }
}

#[allow(clippy::too_many_arguments)]
pub(in crate::files::search) fn search_grep(
    cwd: &Path,
    root: &Path,
    spec: GrepSpec,
    policy: &Policy,
    no_denied: bool,
    workspace_cache: Option<&WorkspaceCache>,
    snapshot_cache: Option<&crate::files::cache::SnapshotCache>,
    cancel: Option<&AtomicBool>,
) -> Result<SearchResult> {
    let max = spec.max;
    let include_ignored = spec.include_ignored;
    let context_omitted = spec.context_omitted;
    let final_budget = WALK_BUDGET_BASE
        .max(max.saturating_mul(256))
        .min(WALK_BUDGET_MAX);
    let global_byte_budget = final_budget.saturating_mul(4).min(WALK_GLOBAL_BYTE_CAP);

    let cached_tree = workspace_cache.and_then(|ws| {
        resolve_or_build_cached_tree(root, include_ignored, policy, no_denied, ws, cancel)
    });
    let (tree_rec, search_trust) = match (&cached_tree, workspace_cache) {
        (Some((rec, trust)), _) => (Some(rec), trust.clone()),
        (None, Some(ws)) => (None, ws.prepare_search_root(root)),
        (None, None) => (
            None,
            SearchTrust {
                case_sensitive: true,
                verified_watcher: None,
            },
        ),
    };

    let job = GrepJob {
        common: WalkCommon {
            root: root.to_owned(),
            wire_cwd: WireCwd::new(cwd),
            glob: spec.glob,
            max,
            deadline: Instant::now() + WALK_DEADLINE,
            visited: AtomicUsize::new(0),
            skipped: AtomicUsize::new(tree_rec.map_or(0, |r| r.skipped)),
            overflow: AtomicBool::new(false),
            matches: Mutex::new(Vec::new()),
        },
        regex: spec.regex,
        literal: spec.literal,
        jump_safe: spec.jump_safe,
        skip_prefilter: spec.skip_prefilter,
        files_only: spec.files_only,
        include_symbols: spec.include_symbols,
        context: spec.context,
        max_per_file: spec.max_per_file,
        kind_mask: spec.kind_mask,
        thread_byte_budget: final_budget,
        global_byte_budget,
        shared_bytes: AtomicUsize::new(0),
        shared_matches: AtomicUsize::new(0),
        stop_walk: AtomicBool::new(false),
        workspace_cache: workspace_cache.cloned(),
        search_trust,
    };

    if let Some(rec) = tree_rec {
        scan_cached_tree_entries(&job, &rec.entries, policy, no_denied, cancel);
    } else {
        let threads = choose_walk_threads(root, include_ignored, true);
        let mut wb = configure_walker(root, include_ignored, policy, no_denied);
        if threads <= 1 {
            let mut visitor = GrepThread::new(&job);
            for entry in wb.build() {
                if matches!(visitor.visit_entry(entry), WalkState::Quit) {
                    break;
                }
            }
            drop(visitor);
        } else {
            wb.threads(threads);
            wb.build_parallel().visit(&mut GrepBuilder(&job));
        }
    }

    let matches = job.common.matches.into_inner().map_err(|_| {
        Failure::new(
            Code::Internal,
            "Parallel grep worker panicked while merging results",
            "Retry the search operation.",
        )
    })?;
    let overflow = job.common.overflow.load(Ordering::Relaxed);
    let (kept, truncated, file_hashes, observed_hashes) = finalize_matches(
        cwd,
        root,
        matches,
        max,
        final_budget,
        overflow,
        !job.files_only && !job.include_symbols,
        !job.files_only && context_omitted,
        workspace_cache,
        &job.search_trust,
        snapshot_cache,
    );
    Ok(SearchResult {
        root: crate::util::clean_path(root),
        matches: kept,
        file_hashes,
        truncated,
        skipped: job.common.skipped.load(Ordering::Relaxed),
        notice: spec.notice,
        observed_hashes,
    })
}
