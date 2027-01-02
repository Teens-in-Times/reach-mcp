//! Platform-specific file identity stamps and `0 ms` event-driven credential cache invalidation (`PERF-04`).
//!
//! Security contract: NEVER uses a fixed TTL window. On Windows, `AuthDirWatch` monitors the
//! parent directory via overlapped `ReadDirectoryChangesW` with a non-blocking `0 ms` kernel event
//! check (`WaitForSingleObject(io_event, 0) == WAIT_TIMEOUT`) bracketed by `rearming`/`dirty`/`change_seq`,
//! guaranteeing instant `0 ms` revocation visibility even for external `reach token revoke` processes
//! while eliminating per-request `spawn_blocking` + `CreateFileW` on steady-state hot hits.
use anyhow::Result;
#[cfg(not(windows))]
use std::time::SystemTime;
use std::{
    fs,
    path::{Path, PathBuf},
    sync::{
        Arc, RwLock,
        atomic::{AtomicU64, Ordering},
    },
};

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    volume_serial: u32,
    file_index_high: u32,
    file_index_low: u32,
    creation_time: (u32, u32),
    last_write_time: (u32, u32),
    len: u64,
}

#[cfg(windows)]
impl FileStamp {
    pub(super) fn from_file(file: &fs::File) -> Result<Self> {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, GetFileInformationByHandle,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        let ok = unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) };
        if ok == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        Ok(Self {
            volume_serial: info.dwVolumeSerialNumber,
            file_index_high: info.nFileIndexHigh,
            file_index_low: info.nFileIndexLow,
            creation_time: (
                info.ftCreationTime.dwHighDateTime,
                info.ftCreationTime.dwLowDateTime,
            ),
            last_write_time: (
                info.ftLastWriteTime.dwHighDateTime,
                info.ftLastWriteTime.dwLowDateTime,
            ),
            len: ((info.nFileSizeHigh as u64) << 32) | (info.nFileSizeLow as u64),
        })
    }

    pub(super) fn from_path(path: &Path) -> Result<Self> {
        let file = fs::File::open(path)?;
        Self::from_file(&file)
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    dev: u64,
    ino: u64,
    ctime: i64,
    ctime_nsec: i64,
    modified: Option<SystemTime>,
    len: u64,
}

#[cfg(unix)]
impl FileStamp {
    fn from_metadata(meta: &fs::Metadata) -> Self {
        use std::os::unix::fs::MetadataExt;
        Self {
            dev: meta.dev(),
            ino: meta.ino(),
            ctime: meta.ctime(),
            ctime_nsec: meta.ctime_nsec(),
            modified: meta.modified().ok(),
            len: meta.len(),
        }
    }

    pub(super) fn from_file(file: &fs::File) -> Result<Self> {
        Ok(Self::from_metadata(&file.metadata()?))
    }

    pub(super) fn from_path(path: &Path) -> Result<Self> {
        Ok(Self::from_metadata(&fs::metadata(path)?))
    }
}

#[cfg(not(any(unix, windows)))]
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

#[cfg(not(any(unix, windows)))]
impl FileStamp {
    pub(super) fn from_file(file: &fs::File) -> Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }

    pub(super) fn from_path(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

#[cfg(windows)]
mod win_dir_watch {
    use std::{
        io, mem,
        os::windows::{
            ffi::OsStrExt,
            io::{AsRawHandle, FromRawHandle, OwnedHandle},
        },
        path::Path,
        ptr,
        sync::{
            Arc, Mutex,
            atomic::{AtomicBool, AtomicU64, Ordering},
        },
        thread::JoinHandle,
    };
    use windows_sys::Win32::{
        Foundation::{
            ERROR_IO_PENDING, ERROR_NOT_FOUND, ERROR_NOTIFY_ENUM_DIR, HANDLE, INVALID_HANDLE_VALUE,
            WAIT_OBJECT_0, WAIT_TIMEOUT,
        },
        Storage::FileSystem::{
            CreateFileW, FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OVERLAPPED, FILE_LIST_DIRECTORY,
            FILE_NOTIFY_CHANGE_ATTRIBUTES, FILE_NOTIFY_CHANGE_CREATION,
            FILE_NOTIFY_CHANGE_FILE_NAME, FILE_NOTIFY_CHANGE_LAST_WRITE,
            FILE_NOTIFY_CHANGE_SECURITY, FILE_NOTIFY_CHANGE_SIZE, FILE_READ_ATTRIBUTES,
            FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE, OPEN_EXISTING,
            ReadDirectoryChangesW,
        },
        System::{
            IO::{CancelIoEx, GetOverlappedResult, OVERLAPPED},
            Threading::{
                CreateEventW, INFINITE, ResetEvent, SetEvent, WaitForMultipleObjects,
                WaitForSingleObject,
            },
        },
    };

    const AUTH_NOTIFY_BUF_U32: usize = 1024;
    const AUTH_NOTIFY_FILTER: u32 = FILE_NOTIFY_CHANGE_FILE_NAME
        | FILE_NOTIFY_CHANGE_LAST_WRITE
        | FILE_NOTIFY_CHANGE_SIZE
        | FILE_NOTIFY_CHANGE_CREATION
        | FILE_NOTIFY_CHANGE_ATTRIBUTES
        | FILE_NOTIFY_CHANGE_SECURITY;

    struct WinEvent(OwnedHandle);
    impl WinEvent {
        fn new_manual() -> io::Result<Self> {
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
        fn is_unsignaled_now(&self) -> bool {
            unsafe { WaitForSingleObject(self.raw(), 0) == WAIT_TIMEOUT }
        }
    }

    struct WatchShared {
        io_event: WinEvent,
        stop_event: WinEvent,
        dirty: AtomicBool,
        rearming: AtomicBool,
        healthy: AtomicBool,
        change_seq: AtomicU64,
    }

    pub(super) struct AuthDirWatch {
        shared: Arc<WatchShared>,
        worker: Mutex<Option<JoinHandle<()>>>,
    }

    fn arm_dir_watch(
        dir: HANDLE,
        io_event: &WinEvent,
        ov: &mut OVERLAPPED,
        buf: &mut [u32; AUTH_NOTIFY_BUF_U32],
    ) -> bool {
        io_event.reset();
        *ov = unsafe { mem::zeroed() };
        ov.hEvent = io_event.raw();
        let ok = unsafe {
            ReadDirectoryChangesW(
                dir,
                buf.as_mut_ptr().cast(),
                (AUTH_NOTIFY_BUF_U32 * mem::size_of::<u32>()) as u32,
                0,
                AUTH_NOTIFY_FILTER,
                ptr::null_mut(),
                ov,
                None,
            )
        };
        if ok != 0 {
            return true;
        }
        io::Error::last_os_error().raw_os_error() == Some(ERROR_IO_PENDING as i32)
    }

    fn run_watch_loop(shared: Arc<WatchShared>, dir_handle: OwnedHandle) {
        let dir = dir_handle.as_raw_handle() as HANDLE;
        let mut buf = Box::new([0u32; AUTH_NOTIFY_BUF_U32]);
        let mut ov: Box<OVERLAPPED> = Box::new(unsafe { mem::zeroed() });
        if !arm_dir_watch(dir, &shared.io_event, &mut ov, &mut buf) {
            shared.dirty.store(true, Ordering::SeqCst);
            shared.healthy.store(false, Ordering::SeqCst);
            shared.rearming.store(false, Ordering::SeqCst);
            return;
        }
        shared.change_seq.fetch_add(1, Ordering::SeqCst);
        shared.rearming.store(false, Ordering::SeqCst);
        let mut pending = true;
        let handles = [shared.stop_event.raw(), shared.io_event.raw()];
        loop {
            let wait_rc = unsafe { WaitForMultipleObjects(2, handles.as_ptr(), 0, INFINITE) };
            if wait_rc == WAIT_OBJECT_0 {
                break;
            }
            if wait_rc == WAIT_OBJECT_0 + 1 {
                shared.rearming.store(true, Ordering::SeqCst);
                shared.dirty.store(true, Ordering::SeqCst);
                shared.change_seq.fetch_add(1, Ordering::SeqCst);

                let mut transferred = 0u32;
                let ok = unsafe { GetOverlappedResult(dir, &*ov, &mut transferred, 0) };
                pending = false;
                if ok == 0 {
                    let code = io::Error::last_os_error().raw_os_error().unwrap_or(0) as u32;
                    if code != ERROR_NOTIFY_ENUM_DIR {
                        shared.healthy.store(false, Ordering::SeqCst);
                        shared.rearming.store(false, Ordering::SeqCst);
                        break;
                    }
                }
                if !arm_dir_watch(dir, &shared.io_event, &mut ov, &mut buf) {
                    shared.healthy.store(false, Ordering::SeqCst);
                    shared.rearming.store(false, Ordering::SeqCst);
                    break;
                }
                pending = true;
                shared.change_seq.fetch_add(1, Ordering::SeqCst);
                shared.rearming.store(false, Ordering::SeqCst);
            } else {
                shared.dirty.store(true, Ordering::SeqCst);
                shared.healthy.store(false, Ordering::SeqCst);
                break;
            }
        }
        if pending {
            unsafe {
                let cancelled = CancelIoEx(dir, &*ov) != 0
                    || io::Error::last_os_error().raw_os_error() == Some(ERROR_NOT_FOUND as i32);
                if cancelled {
                    let mut dummy = 0u32;
                    let _ = GetOverlappedResult(dir, &*ov, &mut dummy, 1);
                } else {
                    mem::forget(ov);
                    mem::forget(buf);
                }
            }
        }
    }

    impl AuthDirWatch {
        pub(super) fn start(auth_file: &Path) -> Option<Self> {
            let parent = match auth_file.parent() {
                Some(p) if !p.as_os_str().is_empty() => p,
                _ => Path::new("."),
            };
            let wide: Vec<u16> = parent.as_os_str().encode_wide().chain([0u16]).collect();
            let raw = unsafe {
                CreateFileW(
                    wide.as_ptr(),
                    FILE_LIST_DIRECTORY | FILE_READ_ATTRIBUTES,
                    FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE,
                    ptr::null(),
                    OPEN_EXISTING,
                    FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OVERLAPPED,
                    ptr::null_mut(),
                )
            };
            if raw == INVALID_HANDLE_VALUE || raw.is_null() {
                return None;
            }
            let dir_handle = unsafe { OwnedHandle::from_raw_handle(raw as _) };
            let shared = Arc::new(WatchShared {
                io_event: WinEvent::new_manual().ok()?,
                stop_event: WinEvent::new_manual().ok()?,
                dirty: AtomicBool::new(true),
                // Keep `rearming = true` until the worker executes its first `ReadDirectoryChangesW`
                // so the kernel directory change buffer is guaranteed armed before `dirty` can clear.
                rearming: AtomicBool::new(true),
                healthy: AtomicBool::new(true),
                change_seq: AtomicU64::new(1),
            });
            let worker_shared = Arc::clone(&shared);
            let jh = std::thread::Builder::new()
                .name("reach-auth-watch".into())
                .spawn(move || run_watch_loop(worker_shared, dir_handle))
                .ok()?;
            Some(Self {
                shared,
                worker: Mutex::new(Some(jh)),
            })
        }

        #[inline]
        pub(super) fn is_healthy(&self) -> bool {
            self.shared.healthy.load(Ordering::SeqCst)
        }

        #[inline]
        pub(super) fn mark_dirty(&self) {
            self.shared.change_seq.fetch_add(1, Ordering::SeqCst);
            self.shared.dirty.store(true, Ordering::SeqCst);
        }

        /// Returns `true` ONLY when the directory watcher is active, `dirty == false`, not
        /// mid-rearm, AND a `0 ms` non-blocking kernel poll confirms `io_event` has zero queued
        /// filesystem notifications (`0.000 ms` external revocation visibility, 0 disk syscalls).
        #[inline]
        pub(super) fn is_clean_zero_ms(&self) -> bool {
            if !self.shared.healthy.load(Ordering::SeqCst)
                || self.shared.dirty.load(Ordering::SeqCst)
                || self.shared.rearming.load(Ordering::SeqCst)
            {
                return false;
            }
            if !self.shared.io_event.is_unsignaled_now() {
                self.shared.dirty.store(true, Ordering::SeqCst);
                return false;
            }
            !self.shared.rearming.load(Ordering::SeqCst)
                && !self.shared.dirty.load(Ordering::SeqCst)
                && self.shared.healthy.load(Ordering::SeqCst)
        }

        /// Snapshot `change_seq` before probing `FileStamp` on disk; returns `None` if a kernel
        /// notification is currently pending or being re-armed so `dirty` stays latched `true`.
        pub(super) fn observe_quiescent_seq(&self) -> Option<u64> {
            if !self.shared.healthy.load(Ordering::SeqCst)
                || self.shared.rearming.load(Ordering::SeqCst)
                || !self.shared.io_event.is_unsignaled_now()
            {
                return None;
            }
            let seq = self.shared.change_seq.load(Ordering::SeqCst);
            if self.shared.rearming.load(Ordering::SeqCst)
                || !self.shared.io_event.is_unsignaled_now()
            {
                None
            } else {
                Some(seq)
            }
        }

        /// Clear `dirty` ONLY if no notification arrived or started re-arming since `obs_seq`.
        pub(super) fn try_clear_dirty(&self, obs_seq: Option<u64>) {
            let Some(seq) = obs_seq else {
                return;
            };
            if self.shared.healthy.load(Ordering::SeqCst)
                && !self.shared.rearming.load(Ordering::SeqCst)
                && self.shared.io_event.is_unsignaled_now()
                && self.shared.change_seq.load(Ordering::SeqCst) == seq
            {
                self.shared.dirty.store(false, Ordering::SeqCst);
                if !self.shared.healthy.load(Ordering::SeqCst)
                    || self.shared.rearming.load(Ordering::SeqCst)
                    || !self.shared.io_event.is_unsignaled_now()
                    || self.shared.change_seq.load(Ordering::SeqCst) != seq
                {
                    self.shared.dirty.store(true, Ordering::SeqCst);
                }
            }
        }
    }

    impl Drop for AuthDirWatch {
        fn drop(&mut self) {
            self.shared.stop_event.set();
            if let Some(jh) = crate::util::lock_or_recover(&self.worker).take() {
                let _ = jh.join();
            }
        }
    }
}

pub(super) struct Snapshot {
    stamp: FileStamp,
    store: Arc<super::Store>,
}

/// Event-validated (`Windows ReadDirectoryChangesW` + `0 ms` kernel poll) and metadata-validated
/// in-memory credential cache. Hot-reloads immediately (`0 ms` delay) whenever `credentials.json`
/// is replaced or modified in-process or externally, while avoiding blocking file opens and
/// `spawn_blocking` hops on steady-state HTTP requests.
pub struct CachedStore {
    path: PathBuf,
    pub(super) cache: RwLock<Option<Snapshot>>,
    reload_lock: tokio::sync::Mutex<()>,
    generation: AtomicU64,
    #[cfg(windows)]
    dir_watch: RwLock<Option<Arc<win_dir_watch::AuthDirWatch>>>,
}

impl CachedStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: RwLock::new(None),
            reload_lock: tokio::sync::Mutex::new(()),
            generation: AtomicU64::new(0),
            #[cfg(windows)]
            dir_watch: RwLock::new(None),
        }
    }

    pub fn invalidate(&self) {
        self.generation.fetch_add(1, Ordering::AcqRel);
        #[cfg(windows)]
        if let Some(watch) = crate::util::rwlock_read_or_recover(&self.dir_watch).as_ref() {
            watch.mark_dirty();
        }
        *crate::util::rwlock_write_or_recover(&self.cache) = None;
    }

    fn lookup_stamp(&self, stamp: FileStamp) -> Option<Arc<super::Store>> {
        crate::util::rwlock_read_or_recover(&self.cache)
            .as_ref()
            .filter(|cached| cached.stamp == stamp)
            .map(|cached| cached.store.clone())
    }

    #[cfg(windows)]
    fn active_watch(&self) -> Option<Arc<win_dir_watch::AuthDirWatch>> {
        if let Some(w) = crate::util::rwlock_read_or_recover(&self.dir_watch).as_ref()
            && w.is_healthy()
        {
            return Some(Arc::clone(w));
        }
        let (started, evicted) = {
            let mut guard = crate::util::rwlock_write_or_recover(&self.dir_watch);
            if let Some(w) = guard.as_ref()
                && w.is_healthy()
            {
                return Some(Arc::clone(w));
            }
            let fresh = win_dir_watch::AuthDirWatch::start(&self.path).map(Arc::new);
            let prev = std::mem::replace(&mut *guard, fresh.clone());
            (fresh, prev)
        };
        drop(evicted);
        started
    }

    #[cfg(not(windows))]
    async fn get_if_fresh(&self) -> Result<Option<Arc<super::Store>>> {
        let path = self.path.clone();
        let stamp = tokio::task::spawn_blocking(move || FileStamp::from_path(&path))
            .await
            .map_err(|e| anyhow::anyhow!("Credential cache stamp task failed: {e}"))??;
        Ok(self.lookup_stamp(stamp))
    }

    #[cfg(windows)]
    async fn get_if_fresh(&self) -> Result<Option<Arc<super::Store>>> {
        let watch = self.active_watch();
        if let Some(w) = watch.as_ref()
            && w.is_clean_zero_ms()
            && let Some(store) = crate::util::rwlock_read_or_recover(&self.cache)
                .as_ref()
                .map(|c| c.store.clone())
        {
            return Ok(Some(store));
        }
        let pre_gen = self.generation.load(Ordering::Acquire);
        let obs_seq = watch.as_ref().and_then(|w| w.observe_quiescent_seq());
        let path = self.path.clone();
        let stamp = tokio::task::spawn_blocking(move || FileStamp::from_path(&path))
            .await
            .map_err(|e| anyhow::anyhow!("Credential cache stamp task failed: {e}"))??;
        let hit = self.lookup_stamp(stamp);
        if hit.is_some()
            && self.generation.load(Ordering::Acquire) == pre_gen
            && let Some(w) = watch.as_ref()
        {
            w.try_clear_dirty(obs_seq);
        }
        Ok(hit)
    }

    pub async fn load(&self) -> Result<Arc<super::Store>> {
        if let Some(store) = self.get_if_fresh().await? {
            return Ok(store);
        }
        let _guard = self.reload_lock.lock().await;
        if let Some(store) = self.get_if_fresh().await? {
            return Ok(store);
        }
        let load_gen = self.generation.load(Ordering::Acquire);
        #[cfg(windows)]
        let watch = self.active_watch();
        #[cfg(windows)]
        let obs_seq = watch.as_ref().and_then(|w| w.observe_quiescent_seq());
        let path = self.path.clone();
        let (new_stamp, store) =
            tokio::task::spawn_blocking(move || -> Result<(FileStamp, Arc<super::Store>)> {
                use std::io::Read;
                let mut file = fs::File::open(&path)?;
                let file_stamp = FileStamp::from_file(&file)?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                let store: super::Store = serde_json::from_slice(&bytes)?;
                store.validate()?;
                Ok((file_stamp, Arc::new(store)))
            })
            .await
            .map_err(|e| anyhow::anyhow!("Credential cache reload task failed: {e}"))??;
        let mut cache = crate::util::rwlock_write_or_recover(&self.cache);
        if self.generation.load(Ordering::Acquire) == load_gen {
            *cache = Some(Snapshot {
                stamp: new_stamp,
                store: store.clone(),
            });
            #[cfg(windows)]
            if let Some(w) = watch.as_ref() {
                w.try_clear_dirty(obs_seq);
            }
        }
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::Ordering;

    #[test]
    fn invalidate_bumps_generation_and_clears_cache() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.json");
        crate::auth::Store::default().save(&path).unwrap();

        let cached = CachedStore::new(path.clone());
        let initial_gen = cached.generation.load(Ordering::Acquire);
        assert_eq!(initial_gen, 0);

        let stamp = FileStamp::from_path(&path).unwrap();
        *crate::util::rwlock_write_or_recover(&cached.cache) = Some(Snapshot {
            stamp,
            store: Arc::new(crate::auth::Store::default()),
        });

        cached.invalidate();
        assert_eq!(cached.generation.load(Ordering::Acquire), initial_gen + 1);
        assert!(crate::util::rwlock_read_or_recover(&cached.cache).is_none());

        // A stale reload carrying the pre-invalidate generation must not repopulate the cache.
        let mut cache = crate::util::rwlock_write_or_recover(&cached.cache);
        if cached.generation.load(Ordering::Acquire) == initial_gen {
            *cache = Some(Snapshot {
                stamp,
                store: Arc::new(crate::auth::Store::default()),
            });
        }
        drop(cache);
        assert!(crate::util::rwlock_read_or_recover(&cached.cache).is_none());
    }

    #[tokio::test]
    async fn dir_watch_recovers_when_parent_created_after_initial_load_attempt() {
        let dir = tempfile::tempdir().unwrap();
        let nested_dir = dir.path().join("late-parent");
        let path = nested_dir.join("credentials.json");

        let cached = CachedStore::new(path.clone());
        assert!(cached.load().await.is_err());

        let mut store = crate::auth::Store::default();
        let (id, token) = store
            .issue("alice", "ReadWrite", vec!["*".into()], Some(3600))
            .unwrap();
        store.save(&path).unwrap();

        let loaded = cached.load().await.unwrap();
        assert!(loaded.authenticate(&token).is_some());

        // Verify external revocation still triggers 0 ms cache invalidation after late directory creation.
        store.credentials.get_mut(&id).unwrap().revoked = true;
        store.save(&path).unwrap();
        let after_revoke = cached.load().await.unwrap();
        assert!(after_revoke.authenticate(&token).is_none());
    }

    #[cfg(windows)]
    #[test]
    fn auth_dir_watch_starts_armed_safely_and_mark_dirty_rejects_stale_seq() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("credentials.json");
        let watch = win_dir_watch::AuthDirWatch::start(&path).expect("start AuthDirWatch");

        // Wait until the background thread completes its initial `ReadDirectoryChangesW` arming.
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
        let obs1 = loop {
            if let Some(seq) = watch.observe_quiescent_seq() {
                break seq;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "AuthDirWatch failed to arm initial ReadDirectoryChangesW within 2s"
            );
            std::thread::sleep(std::time::Duration::from_millis(2));
        };
        assert!(
            obs1 >= 2,
            "initial arming must advance change_seq before clearing rearming (got {obs1})"
        );

        // Concurrent `mark_dirty()` must advance `change_seq` so an in-flight stale `obs1`
        // captured before `invalidate()` cannot clear `dirty` back to false.
        watch.mark_dirty();
        watch.try_clear_dirty(Some(obs1));
        assert!(
            !watch.is_clean_zero_ms(),
            "stale quiescent seq must not clear dirty flag set by mark_dirty()"
        );

        // A fresh quiescent observation after `mark_dirty()` cleanly transitions to steady state.
        let obs2 = watch
            .observe_quiescent_seq()
            .expect("quiescent after mark_dirty");
        assert!(obs2 > obs1);
        watch.try_clear_dirty(Some(obs2));
        assert!(watch.is_clean_zero_ms());
    }
}
