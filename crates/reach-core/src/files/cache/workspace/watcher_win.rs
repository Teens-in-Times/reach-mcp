// Adapted in part from QwinkleTee/fastsh (MIT License)
//! Win32 overlapped `ReadDirectoryChangesW` watcher, `FILE_NOTIFY_INFORMATION` record decoding,
//! `DirectoryId` swap detection, APC/Event `Ping` barrier, and synchronous `CancelIoEx` drain.
#![cfg(windows)]

pub use super::win_fs::{DirectoryId, query_directory_id};
pub(crate) use super::win_fs::{
    file_link_count, stamp_and_links_from_file, stamp_and_links_from_path,
};

use super::{
    MAX_WATCHED_ROOTS, WATCHER_BUF_U32_LEN, WATCHER_PING_TIMEOUT_MS, WorkspaceInner,
    clock_lru::FileUniqueId,
    normalize_path_key,
    tree::InFlightSignal,
    win_fs::{
        directory_id_from_handle, has_case_sensitive_ancestor, is_benign_ntfs_dir_mtime_flush,
        open_dir_no_follow,
    },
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
        FILE_ACTION_ADDED, FILE_ACTION_MODIFIED, FILE_ACTION_REMOVED, FILE_ACTION_RENAMED_NEW_NAME,
        FILE_ACTION_RENAMED_OLD_NAME, FILE_LIST_DIRECTORY, FILE_NOTIFY_CHANGE_DIR_NAME,
        FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE, FILE_NOTIFY_CHANGE_SIZE,
        FILE_NOTIFY_INFORMATION, FILE_READ_ATTRIBUTES, ReadDirectoryChangesW,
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

struct PingState {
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

struct WatcherShared {
    pub(super) id: u64,
    root: PathBuf,
    root_key: String,
    case_sensitive: bool,
    pub(super) dir_id: DirectoryId,
    pub(super) published: AtomicBool,
    pub(super) active: AtomicBool,
    pub(super) stop: AtomicBool,
    pub(super) rearming: AtomicBool,
    reset_epoch: AtomicU64,
    mutation_seq: AtomicU64,
    tree_epoch: AtomicU64,
    pub(super) settled_seq: AtomicU64,
    pub(super) io_event: WinEvent,
    pub(super) stop_event: WinEvent,
    ping: PingState,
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

fn handle_overflow(shared: &WatcherShared, cache: &Weak<WorkspaceInner>) {
    shared.tree_epoch.fetch_add(1, Ordering::SeqCst);
    shared.reset_epoch.fetch_add(1, Ordering::SeqCst);
    shared.mutation_seq.fetch_add(1, Ordering::SeqCst);
    if let Some(inner) = cache.upgrade() {
        inner.purge_prefix_key(&shared.root_key);
        if !shared.case_sensitive {
            let exact_root = normalize_path_key(&shared.root, true);
            if exact_root != shared.root_key {
                inner.purge_prefix_key(&exact_root);
            }
        }
        inner.trees.invalidate_by_watcher(shared.id);
        inner.watchers.clear_case_cache();
    }
    shared.settled_seq.fetch_add(1, Ordering::SeqCst);
}

fn push_unique_str(out: &mut Vec<String>, key: String) {
    if !out.contains(&key) {
        out.push(key);
    }
}

/// Push normalized path keys for `abs_path`, avoiding expensive `fs::canonicalize` syscalls
/// whenever `shared.root` is already canonical and `rel_str` is within the watched root (`LOCK-02`).
/// Falls back to `canonical_key_with_case` only when `inner` currently has cached file-id entries
/// that might be reachable via an internal directory junction/symlink.
fn push_keys_for_path(
    out: &mut Vec<String>,
    abs_path: &Path,
    root_cs: bool,
    need_canonical_probe: bool,
) {
    let cs_modes: &[bool] = if root_cs { &[true] } else { &[false, true] };
    for &cs in cs_modes {
        let raw_k = normalize_path_key(abs_path, cs);
        if need_canonical_probe {
            let canon_k = super::canonical_key_with_case(abs_path, cs);
            if canon_k != raw_k {
                push_unique_str(out, canon_k);
            }
        }
        push_unique_str(out, raw_k);
    }
}

/// Safely decode `FILE_NOTIFY_INFORMATION` records from a `u32`-aligned buffer (`bytes_len` bytes).
fn parse_and_apply_notifications(
    buf_bytes: &[u8],
    shared: &WatcherShared,
    cache: &Weak<WorkspaceInner>,
) {
    let hdr_size = mem::offset_of!(FILE_NOTIFY_INFORMATION, FileName);
    if !buf_bytes.is_empty() && buf_bytes.len() < hdr_size {
        handle_overflow(shared, cache);
        return;
    }
    if buf_bytes.is_empty() {
        return;
    }
    // Pre-bump `mutation_seq` (SeqCst) before reading `any_tracked_file_ids` (SeqCst) so a reader
    // concurrently committing `upsert_guarded` either observes the bumped `mutation_seq` or makes
    // `has_tracked_fids == true` visible to this notification batch (`LOCK-02` Dekker fence).
    let mut bumped_mutation_seq = false;
    let inner_opt = cache.upgrade();
    let mut ensure_mutation_bumped = || {
        if !bumped_mutation_seq {
            shared.mutation_seq.fetch_add(1, Ordering::SeqCst);
            bumped_mutation_seq = true;
        }
    };
    let has_cached_trees = inner_opt
        .as_ref()
        .is_some_and(|inner| inner.trees.cached_count() > 0);
    let has_no_ignore_tree = has_cached_trees
        && inner_opt
            .as_ref()
            .is_some_and(|inner| inner.trees.has_no_ignore_tree());

    let mut offset = 0usize;
    let mut modified_keys: Vec<String> = Vec::new();
    let mut prefix_keys: Vec<String> = Vec::new();
    let mut hardlink_file_ids: Vec<FileUniqueId> = Vec::new();
    let mut structural_change = false;
    let mut sampled_tracked_fids = false;

    while offset.saturating_add(hdr_size) <= buf_bytes.len() && (offset & 3) == 0 {
        let mut next_off = 0u32;
        let mut action = 0u32;
        let mut name_byte_len = 0u32;
        // Read header fields via `copy_nonoverlapping` to avoid any alignment UB.
        unsafe {
            let base = buf_bytes.as_ptr().add(offset);
            ptr::copy_nonoverlapping(base, (&mut next_off as *mut u32).cast(), 4);
            ptr::copy_nonoverlapping(base.add(4), (&mut action as *mut u32).cast(), 4);
            ptr::copy_nonoverlapping(base.add(8), (&mut name_byte_len as *mut u32).cast(), 4);
        }
        let name_bytes = name_byte_len as usize;
        let Some(name_end) = offset
            .checked_add(hdr_size)
            .and_then(|s| s.checked_add(name_bytes))
        else {
            handle_overflow(shared, cache);
            return;
        };
        if name_end > buf_bytes.len() || (name_bytes & 1) != 0 {
            handle_overflow(shared, cache);
            return;
        }
        let u16_len = name_bytes / 2;
        let mut utf16 = Vec::with_capacity(u16_len);
        let name_ptr = unsafe { buf_bytes.as_ptr().add(offset + hdr_size) };
        for i in 0..u16_len {
            let mut ch = 0u16;
            unsafe {
                ptr::copy_nonoverlapping(name_ptr.add(i * 2), (&mut ch as *mut u16).cast(), 2);
            }
            utf16.push(ch);
        }
        // Reject unpaired UTF-16 surrogates into full overflow invalidation rather than lossy
        // U+FFFD replacement so valid keys are never missed.
        let Ok(rel_str) = String::from_utf16(&utf16) else {
            handle_overflow(shared, cache);
            return;
        };
        let abs_path = shared.root.join(&rel_str);

        match action {
            FILE_ACTION_MODIFIED => {
                // `LOCK-02` zero-syscall hot path during compilation bursts (`target/` writes):
                // 1. Pruned build/VCS artifact directories (`target/`, `node_modules/`, `.git/` —
                //    checking ancestor directory components only, never leaf filenames) skip all
                //    Win32 syscalls when `!exact_cached && !has_no_ignore_tree && !rel_str.contains('~')`,
                //    while still bumping `mutation_seq` (SeqCst) so any concurrent cold read inside
                //    that directory cannot backfill stale bytes (`get_watched` only checks `reset_epoch`).
                // 2. For non-pruned files (and cached/short-name/ignore-control files), confirm
                //    `!is_benign_ntfs_dir_mtime_flush` first, then bump `mutation_seq` (SeqCst)
                //    BEFORE reading `any_tracked_file_ids()` (SeqCst Dekker fence) so concurrent
                //    `upsert_guarded` commits either see the bump or expose `tracked_file_ids > 0`
                //    for 8.3 short-name expansion and hard-link/junction `file_id` eviction.
                let is_ig = super::is_ignore_control_path(&abs_path);
                let in_pruned_build_dir = !is_ig
                    && Path::new(&rel_str).parent().is_some_and(|parent| {
                        parent.components().any(|c| {
                            c.as_os_str()
                                .to_str()
                                .is_some_and(crate::files::is_pruned_dir)
                        })
                    });
                let mut candidate_keys = Vec::with_capacity(2);
                push_keys_for_path(&mut candidate_keys, &abs_path, shared.case_sensitive, false);
                let exact_cached = inner_opt.as_ref().is_some_and(|inner| {
                    candidate_keys
                        .iter()
                        .any(|k| inner.contains_exact_key(k.as_str()))
                });

                if in_pruned_build_dir
                    && !exact_cached
                    && !has_no_ignore_tree
                    && !rel_str.contains('~')
                {
                    ensure_mutation_bumped();
                } else if !is_benign_ntfs_dir_mtime_flush(&abs_path) {
                    ensure_mutation_bumped();
                    let live_tracked_fids = sampled_tracked_fids
                        || inner_opt
                            .as_ref()
                            .is_some_and(|inner| inner.any_tracked_file_ids());
                    sampled_tracked_fids = live_tracked_fids;
                    if live_tracked_fids && rel_str.contains('~') {
                        push_keys_for_path(
                            &mut candidate_keys,
                            &abs_path,
                            shared.case_sensitive,
                            true,
                        );
                    }
                    let exact_cached = exact_cached
                        || (live_tracked_fids
                            && rel_str.contains('~')
                            && inner_opt.as_ref().is_some_and(|inner| {
                                candidate_keys
                                    .iter()
                                    .any(|k| inner.contains_exact_key(k.as_str()))
                            }));
                    for k in candidate_keys {
                        push_unique_str(&mut modified_keys, k);
                    }
                    let need_hardlink_probe =
                        live_tracked_fids && (exact_cached || !in_pruned_build_dir);
                    if need_hardlink_probe
                        && let Some((stamp, links)) = stamp_and_links_from_path(&abs_path)
                        && (links > 1 || !exact_cached)
                        && !stamp.file_id.is_none()
                        && !hardlink_file_ids.contains(&stamp.file_id)
                    {
                        hardlink_file_ids.push(stamp.file_id);
                    }
                    if is_ig {
                        structural_change = true;
                    }
                }
            }
            FILE_ACTION_ADDED | FILE_ACTION_RENAMED_NEW_NAME => {
                structural_change = true;
                ensure_mutation_bumped();
                // Read `any_tracked_file_ids()` (SeqCst) AFTER bumping `mutation_seq` (SeqCst)
                // so a concurrent `read_for_search` upsert either observes the bumped `mutation_seq`
                // or exposes its newly inserted `tracked_file_ids > 0` here.
                let live_tracked_fids = sampled_tracked_fids
                    || inner_opt
                        .as_ref()
                        .is_some_and(|inner| inner.any_tracked_file_ids());
                sampled_tracked_fids = live_tracked_fids;
                push_keys_for_path(
                    &mut prefix_keys,
                    &abs_path,
                    shared.case_sensitive,
                    live_tracked_fids,
                );
                // NTFS does not emit notifications for existing hard-link aliases when a new link
                // is added or written through the new name; probe `file_id` ONLY when at least one
                // content shard holds tracked file-id entries (`live_tracked_fids`).
                if live_tracked_fids
                    && let Some((stamp, links)) = stamp_and_links_from_path(&abs_path)
                    && links > 1
                    && !stamp.file_id.is_none()
                    && !hardlink_file_ids.contains(&stamp.file_id)
                {
                    hardlink_file_ids.push(stamp.file_id);
                }
            }
            FILE_ACTION_REMOVED | FILE_ACTION_RENAMED_OLD_NAME => {
                structural_change = true;
                ensure_mutation_bumped();
                let live_tracked_fids = sampled_tracked_fids
                    || inner_opt
                        .as_ref()
                        .is_some_and(|inner| inner.any_tracked_file_ids());
                sampled_tracked_fids = live_tracked_fids;
                push_keys_for_path(
                    &mut prefix_keys,
                    &abs_path,
                    shared.case_sensitive,
                    live_tracked_fids,
                );
            }
            _ => {
                structural_change = true;
                ensure_mutation_bumped();
                let live_tracked_fids = sampled_tracked_fids
                    || inner_opt
                        .as_ref()
                        .is_some_and(|inner| inner.any_tracked_file_ids());
                sampled_tracked_fids = live_tracked_fids;
                push_keys_for_path(
                    &mut prefix_keys,
                    &abs_path,
                    shared.case_sensitive,
                    live_tracked_fids,
                );
            }
        }

        if next_off == 0 {
            break;
        }
        let Some(next) = offset.checked_add(next_off as usize) else {
            handle_overflow(shared, cache);
            return;
        };
        if next <= offset || (next & 3) != 0 || next.saturating_add(hdr_size) > buf_bytes.len() {
            handle_overflow(shared, cache);
            return;
        }
        offset = next;
    }

    if modified_keys.is_empty() && prefix_keys.is_empty() && !structural_change {
        if bumped_mutation_seq {
            shared.settled_seq.fetch_add(1, Ordering::SeqCst);
        }
        return;
    }

    // Strict atomic ordering: bump `mutation_seq` (exactly once per mutating batch) and `tree_epoch`
    // BEFORE evicting shard keys so concurrent readers checking `is_unchanged` never backfill old bytes.
    ensure_mutation_bumped();
    if structural_change {
        shared.tree_epoch.fetch_add(1, Ordering::SeqCst);
    }

    if let Some(inner) = inner_opt {
        for key in &modified_keys {
            inner.purge_exact_key(key);
            if !structural_change {
                inner.trees.mark_file_meta_dirty(key);
            }
        }
        for pfx in &prefix_keys {
            inner.purge_prefix_key(pfx);
        }
        for &fid in &hardlink_file_ids {
            inner.purge_file_id(fid);
        }
        if structural_change {
            inner.watchers.clear_case_cache();
            inner.trees.invalidate_overlapping(&shared.root_key);
            if !shared.case_sensitive {
                let exact_root = normalize_path_key(&shared.root, true);
                if exact_root != shared.root_key {
                    inner.trees.invalidate_overlapping(&exact_root);
                }
            }
        }
    }
    shared.settled_seq.fetch_add(1, Ordering::SeqCst);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::files::cache::workspace::{
        MAX_CACHE_CONTENT_BYTES,
        clock_lru::{FileMetaStamp, UpsertSpec, shard_index},
        watcher_win::{DirectoryId, PingState, WinEvent},
        win_fs::{FILETIME_UNIX_DIFF_100NS, filetime_to_unix_ns},
    };
    use std::sync::{
        Arc,
        atomic::{AtomicBool, AtomicU32, AtomicU64},
    };

    fn make_test_shared(root: &Path) -> (Arc<WorkspaceInner>, Arc<WatcherShared>) {
        let inner = Arc::new(WorkspaceInner::new(true, MAX_CACHE_CONTENT_BYTES));
        let root_key = normalize_path_key(root, false);
        let shared = Arc::new(WatcherShared {
            id: 42,
            root: root.to_path_buf(),
            root_key,
            case_sensitive: false,
            dir_id: DirectoryId(1, 99),
            published: AtomicBool::new(true),
            active: AtomicBool::new(true),
            stop: AtomicBool::new(false),
            rearming: AtomicBool::new(false),
            reset_epoch: AtomicU64::new(1),
            mutation_seq: AtomicU64::new(1),
            tree_epoch: AtomicU64::new(1),
            settled_seq: AtomicU64::new(1),
            io_event: WinEvent::new_manual().expect("io_event"),
            stop_event: WinEvent::new_manual().expect("stop_event"),
            ping: PingState::new().expect("ping"),
            watcher_tid: AtomicU32::new(0),
        });
        (inner, shared)
    }

    fn seed_cached_key(inner: &WorkspaceInner, key: &str, watcher_id: u64, epoch: u64) {
        let shard = &inner.shards[shard_index(key)];
        let seq = shard.observe_invalidation_seq();
        shard.upsert_guarded(
            seq,
            UpsertSpec {
                key,
                stamp: FileMetaStamp {
                    size: 4,
                    mtime_ns: 100,
                    file_id: FileUniqueId::new(1, 55),
                },
                watcher_id,
                content_epoch: epoch,
                is_binary: false,
                text: Some(Arc::from("test")),
                orig_path: None,
            },
        );
    }

    fn encode_notify_record(buf: &mut Vec<u8>, next_off: u32, action: u32, name_utf16: &[u16]) {
        buf.extend_from_slice(&next_off.to_le_bytes());
        buf.extend_from_slice(&action.to_le_bytes());
        let byte_len = (name_utf16.len() * 2) as u32;
        buf.extend_from_slice(&byte_len.to_le_bytes());
        for &ch in name_utf16 {
            buf.extend_from_slice(&ch.to_le_bytes());
        }
    }

    #[test]
    fn filetime_to_unix_ns_matches_1970_epoch_and_100ns_ticks() {
        let ticks = FILETIME_UNIX_DIFF_100NS + 12_345_678;
        let high = (ticks >> 32) as u32;
        let low = (ticks & 0xFFFF_FFFF) as u32;
        assert_eq!(filetime_to_unix_ns(high, low), 1_234_567_800);
        assert_eq!(filetime_to_unix_ns(0, 0), 0);
    }

    #[test]
    fn benign_directory_mtime_modified_event_does_not_bump_tree_epoch() {
        let dir = tempfile::tempdir().expect("tempdir");
        let sub = dir.path().join("subdir");
        std::fs::create_dir(&sub).expect("mkdir sub");
        let (inner, shared) = make_test_shared(dir.path());

        let mut buf = Vec::new();
        let name: Vec<u16> = "subdir".encode_utf16().collect();
        encode_notify_record(&mut buf, 0, FILE_ACTION_MODIFIED, &name);
        parse_and_apply_notifications(&buf, &shared, &Arc::downgrade(&inner));

        assert_eq!(shared.tree_epoch.load(Ordering::SeqCst), 1);
        assert_eq!(shared.mutation_seq.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn gitignore_modified_event_bumps_tree_epoch_without_resetting_watcher() {
        let dir = tempfile::tempdir().expect("tempdir");
        let ig = dir.path().join(".gitignore");
        std::fs::write(&ig, "*.log\n").expect("write gitignore");
        let (inner, shared) = make_test_shared(dir.path());

        let mut buf = Vec::new();
        let name: Vec<u16> = ".gitignore".encode_utf16().collect();
        encode_notify_record(&mut buf, 0, FILE_ACTION_MODIFIED, &name);
        parse_and_apply_notifications(&buf, &shared, &Arc::downgrade(&inner));

        assert_eq!(shared.reset_epoch.load(Ordering::SeqCst), 1);
        assert_eq!(shared.tree_epoch.load(Ordering::SeqCst), 2);
    }

    #[test]
    fn unpaired_utf16_surrogate_or_unaligned_next_offset_triggers_full_overflow_invalidation() {
        let dir = tempfile::tempdir().expect("tempdir");
        let (inner, shared) = make_test_shared(dir.path());
        let k_keep = normalize_path_key(&dir.path().join("safe.rs"), false);
        seed_cached_key(&inner, &k_keep, 42, 1);

        let mut bad_utf16 = Vec::new();
        encode_notify_record(&mut bad_utf16, 0, FILE_ACTION_MODIFIED, &[0xD800, 0x0061]);
        parse_and_apply_notifications(&bad_utf16, &shared, &Arc::downgrade(&inner));
        assert_eq!(shared.reset_epoch.load(Ordering::SeqCst), 2);
        assert!(!inner.shards[shard_index(&k_keep)].contains_key(&k_keep));

        seed_cached_key(&inner, &k_keep, 42, 2);
        let mut bad_align = Vec::new();
        let n1: Vec<u16> = "a.rs".encode_utf16().collect();
        encode_notify_record(&mut bad_align, 14, FILE_ACTION_MODIFIED, &n1);
        bad_align.resize(48, 0);
        parse_and_apply_notifications(&bad_align, &shared, &Arc::downgrade(&inner));
        assert_eq!(shared.reset_epoch.load(Ordering::SeqCst), 3);
        assert!(!inner.shards[shard_index(&k_keep)].contains_key(&k_keep));
    }

    #[test]
    fn cold_cache_and_pruned_dir_modified_events_bump_mutation_seq_to_block_stale_backfill() {
        let dir = tempfile::tempdir().expect("tempdir");
        let src_dir = dir.path().join("src");
        std::fs::create_dir_all(&src_dir).expect("mkdir src");
        std::fs::write(src_dir.join("a.rs"), "v2").expect("write a.rs");
        let (inner, shared) = make_test_shared(dir.path());

        // 1. Empty cache (`tracked_file_ids == 0`, `cached_trees == 0`): modifying a normal file
        //    must still bump `mutation_seq` and `settled_seq` so an in-flight `read_for_search`
        //    snapshot (`pre_mut == 1`) cannot commit stale `v1` bytes into `ContentShard`.
        let mut buf = Vec::new();
        let name: Vec<u16> = "src\\a.rs".encode_utf16().collect();
        encode_notify_record(&mut buf, 0, FILE_ACTION_MODIFIED, &name);
        parse_and_apply_notifications(&buf, &shared, &Arc::downgrade(&inner));
        assert_eq!(shared.mutation_seq.load(Ordering::SeqCst), 2);
        assert_eq!(shared.settled_seq.load(Ordering::SeqCst), 2);
        assert_eq!(shared.tree_epoch.load(Ordering::SeqCst), 1);
        assert_eq!(shared.reset_epoch.load(Ordering::SeqCst), 1);

        // 2. Pruned build directory (`target/objs/unit_0001.o`, absent on disk to prove 0 syscalls):
        //    must bump `mutation_seq` / `settled_seq` without touching `reset_epoch`, `tree_epoch`,
        //    or warm cached root entries.
        let k_warm = normalize_path_key(&dir.path().join("lib.rs"), false);
        seed_cached_key(&inner, &k_warm, 42, 1);
        let mut pruned_buf = Vec::new();
        let pruned_name: Vec<u16> = "target\\objs\\unit_0001.o".encode_utf16().collect();
        encode_notify_record(&mut pruned_buf, 0, FILE_ACTION_MODIFIED, &pruned_name);
        parse_and_apply_notifications(&pruned_buf, &shared, &Arc::downgrade(&inner));
        assert_eq!(shared.mutation_seq.load(Ordering::SeqCst), 3);
        assert_eq!(shared.settled_seq.load(Ordering::SeqCst), 3);
        assert_eq!(shared.reset_epoch.load(Ordering::SeqCst), 1);
        assert_eq!(shared.tree_epoch.load(Ordering::SeqCst), 1);
        assert!(inner.shards[shard_index(&k_warm)].contains_key(&k_warm));
    }
}
