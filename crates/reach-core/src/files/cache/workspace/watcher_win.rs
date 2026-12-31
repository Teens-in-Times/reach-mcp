// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Win32 overlapped `ReadDirectoryChangesW` watcher with `DirectoryId` swap detection,
//! APC/Event `Ping` barrier, `rearming` double-checked bracket, and synchronous `CancelIoEx` drain.
#![cfg(windows)]

pub use super::win_fs::{DirectoryId, query_directory_id};
pub(crate) use super::win_fs::{
    file_link_count, stamp_and_links_from_file, stamp_and_links_from_path,
};

use super::{
    MAX_WATCHED_ROOTS, WATCHER_BUF_U32_LEN, WATCHER_PING_TIMEOUT_MS, WorkspaceInner,
    normalize_path_key,
    tree::InFlightSignal,
    watcher_win_parse::{handle_overflow, parse_and_apply_notifications},
    win_fs::{directory_id_from_handle, has_case_sensitive_ancestor, open_dir_no_follow},
};
use crate::util::{lock_or_recover, rwlock_write_or_recover};
use std::{
    collections::{HashMap, VecDeque},
    io, mem,
    os::windows::io::{AsRawHandle, FromRawHandle, OwnedHandle},
    path::{Path, PathBuf},
    ptr,
    sync::{
        Arc, Condvar, Mutex, RwLock, Weak,
        atomic::{AtomicBool, AtomicU32, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use windows_sys::Win32::{
    Foundation::{
        ERROR_IO_INCOMPLETE, ERROR_IO_PENDING, ERROR_NOT_FOUND, ERROR_NOTIFY_ENUM_DIR,
        ERROR_OPERATION_ABORTED, HANDLE, WAIT_OBJECT_0, WAIT_TIMEOUT,
    },
    Storage::FileSystem::{
        FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME, FILE_NOTIFY_CHANGE_FILE_NAME,
        FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE, FILE_READ_ATTRIBUTES,
        ReadDirectoryChangesW,
    },
    System::{
        IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
        Threading::{
            CreateEventW, GetCurrentThread, GetCurrentThreadId, INFINITE, ResetEvent, SetEvent,
            SetThreadPriority, SwitchToThread, THREAD_PRIORITY_ABOVE_NORMAL,
            WaitForMultipleObjects, WaitForSingleObject,
        },
    },
};

const STOP_JOIN_FAST_MS: u32 = 50;
const STOP_JOIN_DROP_MS: u32 = 500;
const WATCHER_START_WAIT_TIMEOUT: Duration = Duration::from_millis(500);
const NOTIFY_FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
    | FILE_NOTIFY_CHANGE_DIR_NAME
    | FILE_NOTIFY_CHANGE_LAST_WRITE
    | FILE_NOTIFY_CHANGE_SIZE;

pub(super) struct WinEvent(OwnedHandle);

impl WinEvent {
    pub(super) fn new_manual() -> io::Result<Self> {
        let raw = unsafe { CreateEventW(ptr::null(), 1, 0, ptr::null()) };
        if raw.is_null() {
            return Err(io::Error::last_os_error());
        }
        Ok(Self(unsafe { OwnedHandle::from_raw_handle(raw as _) }))
    }

    #[inline]
    fn raw(&self) -> HANDLE {
        self.0.as_raw_handle() as HANDLE
    }

    #[inline]
    fn set(&self) {
        unsafe {
            let _ = SetEvent(self.raw());
        }
    }

    #[inline]
    fn reset(&self) {
        unsafe {
            let _ = ResetEvent(self.raw());
        }
    }

    #[inline]
    fn is_timeout_zero(&self) -> bool {
        unsafe { WaitForSingleObject(self.raw(), 0) == WAIT_TIMEOUT }
    }
}

pub(super) struct PingState {
    event: WinEvent,
    asked: AtomicU64,
    answered: AtomicU64,
    mu: Mutex<()>,
    cv: Condvar,
}

impl PingState {
    pub(super) fn new() -> io::Result<Self> {
        Ok(Self {
            event: WinEvent::new_manual()?,
            asked: AtomicU64::new(0),
            answered: AtomicU64::new(0),
            mu: Mutex::new(()),
            cv: Condvar::new(),
        })
    }

    fn ask(&self) -> u64 {
        let ticket = self.asked.fetch_add(1, Ordering::SeqCst) + 1;
        self.event.set();
        ticket
    }

    #[inline]
    fn is_answered(&self, ticket: u64) -> bool {
        self.answered.load(Ordering::SeqCst) >= ticket
    }

    fn wake_waiters(&self) {
        let _g = lock_or_recover(&self.mu);
        self.cv.notify_all();
    }

    /// Answer pending `ping` tickets only when `io_event` remains completely quiet across two
    /// consecutive polls separated by a scheduler yield window.
    fn answer_unless_changed(&self, io_event: &WinEvent) {
        self.event.reset();
        let ticket = self.asked.load(Ordering::SeqCst);
        if !io_event.is_timeout_zero() {
            self.event.set();
            return;
        }
        unsafe {
            let _ = SwitchToThread();
        }
        if !io_event.is_timeout_zero() {
            self.event.set();
            return;
        }
        self.answered.fetch_max(ticket, Ordering::SeqCst);
        self.wake_waiters();
    }
}

pub(super) struct WatcherShared {
    pub(super) id: u64,
    pub(super) root: PathBuf,
    pub(super) root_key: String,
    pub(super) case_sensitive: bool,
    pub(super) dir_id: DirectoryId,
    pub(super) published: AtomicBool,
    pub(super) active: AtomicBool,
    pub(super) stop: AtomicBool,
    pub(super) rearming: AtomicBool,
    pub(super) reset_epoch: AtomicU64,
    pub(super) mutation_seq: AtomicU64,
    pub(super) tree_epoch: AtomicU64,
    pub(super) settled_seq: AtomicU64,
    pub(super) io_event: WinEvent,
    pub(super) stop_event: WinEvent,
    pub(super) ping: PingState,
    pub(super) watcher_tid: AtomicU32,
}

struct RearmBracket<'a>(&'a AtomicBool);
impl<'a> RearmBracket<'a> {
    fn enter(flag: &'a AtomicBool) -> Self {
        flag.store(true, Ordering::SeqCst);
        Self(flag)
    }
}
impl Drop for RearmBracket<'_> {
    fn drop(&mut self) {
        self.0.store(false, Ordering::SeqCst);
    }
}

/// Overlapped `ReadDirectoryChangesW` guard that strictly binds a non-NULL manual-reset `hEvent`
/// and synchronously cancels + drains any in-flight kernel IRP before releasing `buf` or `ov`.
struct OverlappedIoGuard<'a> {
    dir: HANDLE,
    io_event: HANDLE,
    ov: Box<OVERLAPPED>,
    buf: &'a mut [u32; WATCHER_BUF_U32_LEN],
    pending: bool,
}

impl<'a> OverlappedIoGuard<'a> {
    fn new(dir: HANDLE, io_event: HANDLE, buf: &'a mut [u32; WATCHER_BUF_U32_LEN]) -> Self {
        Self {
            dir,
            io_event,
            ov: Box::new(unsafe { mem::zeroed() }),
            buf,
            pending: false,
        }
    }

    fn arm(&mut self, rearming: &AtomicBool) -> io::Result<()> {
        if self.pending {
            return Ok(());
        }
        let _bracket = RearmBracket::enter(rearming);
        unsafe {
            let _ = ResetEvent(self.io_event);
        }
        *self.ov = unsafe { mem::zeroed() };
        // Invariant: `ov.hEvent` is ALWAYS a valid manual-reset event handle, never NULL.
        // For overlapped asynchronous `ReadDirectoryChangesW`, `lpBytesReturned` MUST be NULL.
        self.ov.hEvent = self.io_event;
        let ok = unsafe {
            ReadDirectoryChangesW(
                self.dir,
                self.buf.as_mut_ptr().cast(),
                (WATCHER_BUF_U32_LEN * mem::size_of::<u32>()) as u32,
                1,
                NOTIFY_FILTER,
                ptr::null_mut(),
                &mut *self.ov,
                None,
            )
        };
        if ok != 0 {
            self.pending = true;
            return Ok(());
        }
        let err = io::Error::last_os_error();
        if err.raw_os_error() == Some(ERROR_IO_PENDING as i32) {
            self.pending = true;
            Ok(())
        } else {
            self.pending = false;
            Err(err)
        }
    }

    fn complete_ready(&mut self) -> Result<u32, u32> {
        let mut transferred = 0u32;
        let ok = unsafe { GetOverlappedResult(self.dir, &*self.ov, &mut transferred, 0) };
        if ok != 0 {
            self.pending = false;
            Ok(transferred)
        } else {
            let code = io::Error::last_os_error()
                .raw_os_error()
                .map_or(u32::MAX, |c| c as u32);
            if code != ERROR_IO_INCOMPLETE {
                self.pending = false;
            }
            Err(code)
        }
    }

    fn cancel_and_drain(&mut self) {
        if !self.pending {
            return;
        }
        unsafe {
            let ok = CancelIoEx(self.dir, &*self.ov);
            let _not_found = ok == 0
                && io::Error::last_os_error().raw_os_error() == Some(ERROR_NOT_FOUND as i32);
            let mut dummy = 0u32;
            // Safe deadlock-free synchronous drain (`bWait = 1`) because `ov.hEvent` is a
            // dedicated manual-reset event and `dir` is not bound to an IOCP with NULL event.
            let _ = GetOverlappedResult(self.dir, &*self.ov, &mut dummy, 1);
        }
        self.pending = false;
    }
}

impl Drop for OverlappedIoGuard<'_> {
    fn drop(&mut self) {
        self.cancel_and_drain();
    }
}

/// Top-of-stack guard inside the watcher thread ensuring clean epoch invalidation and content
/// eviction on normal exit, I/O error exit, or thread panic.
struct WatcherExitGuard {
    shared: Arc<WatcherShared>,
    cache: Weak<WorkspaceInner>,
}

impl Drop for WatcherExitGuard {
    fn drop(&mut self) {
        self.shared.active.store(false, Ordering::SeqCst);
        self.shared.reset_epoch.fetch_add(1, Ordering::SeqCst);
        self.shared.mutation_seq.fetch_add(1, Ordering::SeqCst);
        self.shared.tree_epoch.fetch_add(1, Ordering::SeqCst);
        // Unpublished watchers (e.g. startup failures or lost duplicate races) never served
        // cache entries or trees and must not evict live data or bump global tree epochs.
        if self.shared.published.load(Ordering::Acquire)
            && let Some(inner) = self.cache.upgrade()
        {
            inner.purge_prefix_key(&self.shared.root_key);
            if !self.shared.case_sensitive {
                let exact_root = normalize_path_key(&self.shared.root, true);
                if exact_root != self.shared.root_key {
                    inner.purge_prefix_key(&exact_root);
                }
            }
            inner.trees.invalidate_by_watcher(self.shared.id);
            inner.watchers.clear_case_cache();
        }
        self.shared.settled_seq.fetch_add(1, Ordering::SeqCst);
        self.shared.ping.wake_waiters();
    }
}

fn run_watcher_thread(
    shared: Arc<WatcherShared>,
    dir_handle: OwnedHandle,
    cache: Weak<WorkspaceInner>,
    ready_tx: std::sync::mpsc::SyncSender<bool>,
) {
    // Declared FIRST so `WatcherExitGuard` drops LAST after `OverlappedIoGuard`, `raw_buf`, and `dir_handle`.
    let _exit_guard = WatcherExitGuard {
        shared: Arc::clone(&shared),
        cache: Weak::clone(&cache),
    };
    shared
        .watcher_tid
        .store(unsafe { GetCurrentThreadId() }, Ordering::Release);
    unsafe {
        let _ = SetThreadPriority(GetCurrentThread(), THREAD_PRIORITY_ABOVE_NORMAL);
    }

    let _dir_owner = dir_handle;
    let dir_raw = _dir_owner.as_raw_handle() as HANDLE;
    let mut raw_buf: Box<[u32; WATCHER_BUF_U32_LEN]> = Box::new([0u32; WATCHER_BUF_U32_LEN]);
    let mut io_guard = OverlappedIoGuard::new(dir_raw, shared.io_event.raw(), &mut raw_buf);

    if io_guard.arm(&shared.rearming).is_err() {
        let _ = ready_tx.send(false);
        return;
    }
    let _ = ready_tx.send(true);

    let wait_handles = [
        shared.io_event.raw(),
        shared.stop_event.raw(),
        shared.ping.event.raw(),
    ];

    while !shared.stop.load(Ordering::Acquire) {
        let rc = unsafe { WaitForMultipleObjects(3, wait_handles.as_ptr(), 0, INFINITE) };
        if shared.stop.load(Ordering::Acquire) || rc == WAIT_OBJECT_0 + 1 {
            break;
        }
        if rc == WAIT_OBJECT_0 {
            match io_guard.complete_ready() {
                Ok(0) | Err(ERROR_NOTIFY_ENUM_DIR) => {
                    handle_overflow(&shared, &cache);
                    if io_guard.arm(&shared.rearming).is_err() {
                        break;
                    }
                }
                Ok(bytes_returned) => {
                    let byte_cap =
                        (bytes_returned as usize).min(WATCHER_BUF_U32_LEN * mem::size_of::<u32>());
                    // Copy out the notification slice before immediately rearming `ReadDirectoryChangesW`
                    // so the kernel watch window stays maximally continuous.
                    let slice_ptr = io_guard.buf.as_ptr().cast::<u8>();
                    let snapshot =
                        unsafe { std::slice::from_raw_parts(slice_ptr, byte_cap) }.to_vec();
                    let arm_res = io_guard.arm(&shared.rearming);
                    parse_and_apply_notifications(&snapshot, &shared, &cache);
                    if arm_res.is_err() {
                        break;
                    }
                }
                Err(ERROR_IO_INCOMPLETE) => continue,
                Err(ERROR_OPERATION_ABORTED) => break,
                Err(_) => break,
            }
        } else if rc == WAIT_OBJECT_0 + 2 {
            shared.ping.answer_unless_changed(&shared.io_event);
        } else {
            break;
        }
    }
    io_guard.cancel_and_drain();
}

/// Handle to a background `ReadDirectoryChangesW` directory watcher for one workspace root.
pub struct DirWatcher {
    shared: Arc<WatcherShared>,
    join_handle: Mutex<Option<JoinHandle<()>>>,
}

impl DirWatcher {
    fn start(
        id: u64,
        root: PathBuf,
        root_key: String,
        case_sensitive: bool,
        cache: Weak<WorkspaceInner>,
    ) -> Option<Arc<Self>> {
        let dir_handle =
            open_dir_no_follow(&root, FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES, true).ok()?;
        let dir_id = directory_id_from_handle(dir_handle.as_raw_handle() as HANDLE)?;
        let shared = Arc::new(WatcherShared {
            id,
            root,
            root_key,
            case_sensitive,
            dir_id,
            published: AtomicBool::new(false),
            active: AtomicBool::new(true),
            stop: AtomicBool::new(false),
            rearming: AtomicBool::new(false),
            reset_epoch: AtomicU64::new(1),
            mutation_seq: AtomicU64::new(1),
            tree_epoch: AtomicU64::new(1),
            settled_seq: AtomicU64::new(1),
            io_event: WinEvent::new_manual().ok()?,
            stop_event: WinEvent::new_manual().ok()?,
            ping: PingState::new().ok()?,
            watcher_tid: AtomicU32::new(0),
        });
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let th_shared = Arc::clone(&shared);
        let jh = thread::Builder::new()
            .name(format!("reach-ws-watch-{id}"))
            .spawn(move || run_watcher_thread(th_shared, dir_handle, cache, ready_tx))
            .ok()?;
        let armed = ready_rx
            .recv_timeout(Duration::from_millis(250))
            .unwrap_or(false);
        let watcher = Arc::new(Self {
            shared,
            join_handle: Mutex::new(Some(jh)),
        });
        if !armed {
            watcher.stop_and_join(STOP_JOIN_FAST_MS);
            return None;
        }
        Some(watcher)
    }

    #[inline]
    pub fn id(&self) -> u64 {
        self.shared.id
    }

    #[inline]
    pub fn directory_id(&self) -> DirectoryId {
        self.shared.dir_id
    }

    #[inline]
    pub fn is_active(&self) -> bool {
        self.shared.active.load(Ordering::Acquire) && !self.shared.stop.load(Ordering::Acquire)
    }

    #[inline]
    pub fn reset_epoch(&self) -> u64 {
        self.shared.reset_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub fn tree_epoch(&self) -> u64 {
        self.shared.tree_epoch.load(Ordering::Acquire)
    }

    #[inline]
    pub fn snapshot_epochs(&self) -> (u64, u64) {
        (
            self.shared.reset_epoch.load(Ordering::SeqCst),
            self.shared.mutation_seq.load(Ordering::SeqCst),
        )
    }

    #[inline]
    pub fn is_unchanged(&self, pre_reset: u64, pre_mut: u64) -> bool {
        self.is_active()
            && self.shared.reset_epoch.load(Ordering::SeqCst) == pre_reset
            && self.shared.mutation_seq.load(Ordering::SeqCst) == pre_mut
    }

    #[inline]
    fn pending(&self) -> bool {
        self.shared.rearming.load(Ordering::SeqCst)
            || !self.shared.io_event.is_timeout_zero()
            || self.shared.rearming.load(Ordering::SeqCst)
    }

    /// Verify `root` still resolves to the exact watched `DirectoryId` (neither renamed nor
    /// replaced with a junction/symlink). Retires the watcher immediately on mismatch.
    pub fn matches_root(&self, root: &Path) -> bool {
        if !self.is_active() {
            return false;
        }
        if query_directory_id(root) == Some(self.shared.dir_id) {
            true
        } else {
            self.stop_and_join(STOP_JOIN_FAST_MS);
            false
        }
    }

    /// Execute the bounded `<= 5ms` `Ping` barrier confirming all queued kernel notifications
    /// have been processed and invalidated before trusting zero-syscall cache hits.
    pub fn current(&self) -> bool {
        if !self.matches_root(&self.shared.root) {
            return false;
        }
        self.current_after_root_verified()
    }

    /// Execute the `<= 5ms` `Ping` barrier when the caller (`ensure_watched`) has just verified
    /// `matches_root`, avoiding back-to-back duplicate Win32 `CreateFileW` root checks.
    pub(crate) fn current_after_root_verified(&self) -> bool {
        let deadline = Instant::now() + Duration::from_millis(WATCHER_PING_TIMEOUT_MS);
        let mut ticket = self.shared.ping.ask();
        loop {
            if !self.is_active() {
                return false;
            }
            if self.shared.ping.is_answered(ticket) {
                if !self.pending() && self.shared.ping.is_answered(ticket) {
                    return self.is_active();
                }
                // New `io_event` arrived around the ping window; ask a fresh ticket in remaining time.
                ticket = self.shared.ping.ask();
            }
            let now = Instant::now();
            if now >= deadline {
                return false;
            }
            let wait = deadline
                .saturating_duration_since(now)
                .min(Duration::from_micros(500));
            let guard = lock_or_recover(&self.shared.ping.mu);
            if self.shared.ping.is_answered(ticket) {
                continue;
            }
            let _ = self.shared.ping.cv.wait_timeout(guard, wait);
        }
    }

    pub fn stop_and_join(&self, timeout_ms: u32) {
        self.shared.stop.store(true, Ordering::SeqCst);
        self.shared.active.store(false, Ordering::SeqCst);
        self.shared.stop_event.set();
        self.shared.ping.wake_waiters();

        let caller_tid = unsafe { GetCurrentThreadId() };
        if caller_tid != 0 && caller_tid == self.shared.watcher_tid.load(Ordering::Acquire) {
            return;
        }
        let mut slot = lock_or_recover(&self.join_handle);
        let finished = slot.as_ref().is_some_and(|jh| {
            let raw = jh.as_raw_handle() as HANDLE;
            unsafe { WaitForSingleObject(raw, timeout_ms) == WAIT_OBJECT_0 }
        });
        if finished && let Some(jh) = slot.take() {
            let _ = jh.join();
        }
    }
}

impl Drop for DirWatcher {
    fn drop(&mut self) {
        self.stop_and_join(STOP_JOIN_DROP_MS);
    }
}

/// Panic-safe RAII Singleflight guard for per-`root_key` watcher startup (`LOCK-02`).
struct WatcherStartGuard<'a> {
    registry: &'a WatcherRegistry,
    root_key: String,
    signal: Arc<InFlightSignal>,
}

impl Drop for WatcherStartGuard<'_> {
    fn drop(&mut self) {
        {
            let mut inflight = lock_or_recover(&self.registry.starting);
            if inflight
                .get(&self.root_key)
                .is_some_and(|cur| Arc::ptr_eq(cur, &self.signal))
            {
                inflight.remove(&self.root_key);
            }
        }
        self.signal.complete();
    }
}

pub(crate) struct WatcherRegistry {
    next_id: AtomicU64,
    starting: Mutex<HashMap<String, Arc<InFlightSignal>>>,
    watchers: Mutex<VecDeque<Arc<DirWatcher>>>,
    pub(crate) cs_ancestors: RwLock<hashlink::LinkedHashMap<PathBuf, bool>>,
}

impl Default for WatcherRegistry {
    fn default() -> Self {
        Self {
            next_id: AtomicU64::new(1),
            starting: Mutex::new(HashMap::new()),
            watchers: Mutex::new(VecDeque::new()),
            cs_ancestors: RwLock::new(hashlink::LinkedHashMap::new()),
        }
    }
}

impl WatcherRegistry {
    pub(crate) fn is_case_sensitive(&self, path: &Path) -> bool {
        let dir = if path.is_dir() {
            path
        } else {
            path.parent().unwrap_or(path)
        };
        has_case_sensitive_ancestor(dir, &self.cs_ancestors)
    }

    /// Zero-`is_dir()` case-sensitivity check when `dir_path` is already known to be a directory.
    pub(crate) fn is_case_sensitive_dir(&self, dir_path: &Path) -> bool {
        has_case_sensitive_ancestor(dir_path, &self.cs_ancestors)
    }

    /// Zero-`is_dir()` case-sensitivity check for known regular file paths on the read hot path.
    pub(crate) fn is_case_sensitive_file(&self, file_path: &Path) -> bool {
        let dir = file_path.parent().unwrap_or(file_path);
        has_case_sensitive_ancestor(dir, &self.cs_ancestors)
    }

    pub(crate) fn clear_case_cache(&self) {
        rwlock_write_or_recover(&self.cs_ancestors).clear();
    }

    /// Synchronously bump `mutation_seq` (and `tree_epoch` on structural changes) for any active
    /// watcher overlapping `path_key` so callers snapshotting epochs observe T3 mutations immediately.
    pub(crate) fn bump_covering_epochs(&self, path_key: &str, structural: bool) {
        if structural {
            self.clear_case_cache();
        }
        let guard = lock_or_recover(&self.watchers);
        for dw in guard.iter() {
            if dw.is_active() && super::key_overlaps_invalidation(&dw.shared.root_key, path_key) {
                dw.shared.mutation_seq.fetch_add(1, Ordering::SeqCst);
                if structural {
                    dw.shared.tree_epoch.fetch_add(1, Ordering::SeqCst);
                }
            }
        }
    }

    /// Find an active watcher covering `path` (either exact root or an ancestor root).
    pub(crate) fn find_covering(&self, path_key: &str) -> Option<Arc<DirWatcher>> {
        let guard = lock_or_recover(&self.watchers);
        guard
            .iter()
            .find(|dw| {
                dw.is_active() && super::key_matches_or_inside(path_key, &dw.shared.root_key)
            })
            .cloned()
    }

    pub(crate) fn find_by_id(&self, id: u64) -> Option<Arc<DirWatcher>> {
        if id == 0 {
            return None;
        }
        let guard = lock_or_recover(&self.watchers);
        guard
            .iter()
            .find(|dw| dw.id() == id && dw.is_active())
            .cloned()
    }

    /// Ensure an active `DirWatcher` watches `canon_root` (or an ancestor of it), coordinating
    /// per-`root_key` Singleflight cold startup (`LOCK-02`, zero blocking across distinct roots)
    /// and FIFO eviction at `MAX_WATCHED_ROOTS` (`8`).
    pub(crate) fn ensure_watched(
        &self,
        canon_root: &Path,
        case_sensitive: bool,
        cache: &Arc<WorkspaceInner>,
    ) -> Option<Arc<DirWatcher>> {
        let root_key = normalize_path_key(canon_root, case_sensitive);
        for _round in 0..2 {
            if let Some(existing) = self.find_covering(&root_key)
                && existing.matches_root(&existing.shared.root)
            {
                return Some(existing);
            }

            let wait_or_lead = {
                let mut starting = lock_or_recover(&self.starting);
                if let Some(sig) = starting.get(&root_key).cloned() {
                    Err(sig)
                } else {
                    let sig = Arc::new(InFlightSignal::new());
                    starting.insert(root_key.clone(), Arc::clone(&sig));
                    Ok(WatcherStartGuard {
                        registry: self,
                        root_key: root_key.clone(),
                        signal: sig,
                    })
                }
            };

            match wait_or_lead {
                Err(sig) => {
                    sig.wait_timeout(WATCHER_START_WAIT_TIMEOUT);
                }
                Ok(_leader_guard) => {
                    if let Some(existing) = self.find_covering(&root_key)
                        && existing.matches_root(&existing.shared.root)
                    {
                        return Some(existing);
                    }
                    let id = self.next_id.fetch_add(1, Ordering::Relaxed);
                    let started = DirWatcher::start(
                        id,
                        canon_root.to_path_buf(),
                        root_key.clone(),
                        case_sensitive,
                        Arc::downgrade(cache),
                    )?;

                    let mut evicted: Vec<Arc<DirWatcher>> = Vec::new();
                    let chosen = {
                        let mut guard = lock_or_recover(&self.watchers);
                        guard.retain(|dw| dw.is_active());
                        if let Some(existing) = guard
                            .iter()
                            .find(|dw| super::key_matches_or_inside(&root_key, &dw.shared.root_key))
                            .cloned()
                        {
                            evicted.push(started);
                            existing
                        } else {
                            // Consolidate any narrower child watchers strictly inside `root_key`
                            // so the broader parent watcher supersedes them cleanly in 1 slot.
                            guard.retain(|dw| {
                                if super::key_matches_or_inside(&dw.shared.root_key, &root_key) {
                                    evicted.push(Arc::clone(dw));
                                    false
                                } else {
                                    true
                                }
                            });
                            while guard.len() >= MAX_WATCHED_ROOTS {
                                if let Some(old) = guard.pop_front() {
                                    evicted.push(old);
                                }
                            }
                            started.shared.published.store(true, Ordering::Release);
                            guard.push_back(Arc::clone(&started));
                            started
                        }
                    };
                    drop(_leader_guard);
                    for old in evicted {
                        old.stop_and_join(STOP_JOIN_FAST_MS);
                    }
                    return Some(chosen);
                }
            }
        }
        self.find_covering(&root_key)
            .filter(|dw| dw.matches_root(&dw.shared.root))
    }

    pub(crate) fn watched_count(&self) -> usize {
        let mut guard = lock_or_recover(&self.watchers);
        guard.retain(|dw| dw.is_active());
        guard.len()
    }

    pub(crate) fn shutdown_all(&self) {
        let drained: Vec<Arc<DirWatcher>> = {
            let mut guard = lock_or_recover(&self.watchers);
            guard.drain(..).collect()
        };
        for dw in drained {
            dw.stop_and_join(STOP_JOIN_DROP_MS);
        }
    }
}

impl Drop for WatcherRegistry {
    fn drop(&mut self) {
        self.shutdown_all();
    }
}
