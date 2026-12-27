//! Platform-specific file identity stamps for zero-sleep credential cache invalidation.
use anyhow::Result;
#[cfg(not(windows))]
use std::time::SystemTime;
use std::{fs, path::Path};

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

pub(super) struct Snapshot {
    stamp: FileStamp,
    store: std::sync::Arc<super::Store>,
}

/// Metadata-validated in-memory credential cache. Hot-reloads immediately whenever
/// `credentials.json` is replaced or modified, while avoiding blocking file reads and
/// JSON parsing on the Tokio hot path.
pub struct CachedStore {
    path: std::path::PathBuf,
    pub(super) cache: std::sync::RwLock<Option<Snapshot>>,
    reload_lock: tokio::sync::Mutex<()>,
    generation: std::sync::atomic::AtomicU64,
}

impl CachedStore {
    pub fn new(path: std::path::PathBuf) -> Self {
        Self {
            path,
            cache: std::sync::RwLock::new(None),
            reload_lock: tokio::sync::Mutex::new(()),
            generation: std::sync::atomic::AtomicU64::new(0),
        }
    }

    pub fn invalidate(&self) {
        self.generation
            .fetch_add(1, std::sync::atomic::Ordering::AcqRel);
        *crate::util::rwlock_write_or_recover(&self.cache) = None;
    }

    fn lookup_stamp(&self, stamp: FileStamp) -> Option<std::sync::Arc<super::Store>> {
        crate::util::rwlock_read_or_recover(&self.cache)
            .as_ref()
            .filter(|cached| cached.stamp == stamp)
            .map(|cached| cached.store.clone())
    }

    #[cfg(not(windows))]
    async fn get_if_fresh(&self) -> Result<Option<std::sync::Arc<super::Store>>> {
        let stamp = FileStamp::from_path(&self.path)?;
        Ok(self.lookup_stamp(stamp))
    }

    #[cfg(windows)]
    async fn get_if_fresh(&self) -> Result<Option<std::sync::Arc<super::Store>>> {
        // Offload CreateFileW + GetFileInformationByHandle + CloseHandle off Tokio worker threads
        // while preserving 0 ms hot-reload / revocation visibility (no TTL caching).
        let path = self.path.clone();
        let stamp = tokio::task::spawn_blocking(move || FileStamp::from_path(&path))
            .await
            .map_err(|e| anyhow::anyhow!("Credential cache stamp task failed: {e}"))??;
        Ok(self.lookup_stamp(stamp))
    }

    pub async fn load(&self) -> Result<std::sync::Arc<super::Store>> {
        // On Unix, a lightweight local stat avoids a `spawn_blocking` hop on every HTTP request;
        // on Windows, `get_if_fresh` offloads handle open/stat via `spawn_blocking`. Both preserve
        // 0 ms hot-reload / revocation visibility.
        if let Some(store) = self.get_if_fresh().await? {
            return Ok(store);
        }
        let _guard = self.reload_lock.lock().await;
        if let Some(store) = self.get_if_fresh().await? {
            return Ok(store);
        }
        let load_gen = self.generation.load(std::sync::atomic::Ordering::Acquire);
        let path = self.path.clone();
        let (new_stamp, store) = tokio::task::spawn_blocking(
            move || -> Result<(FileStamp, std::sync::Arc<super::Store>)> {
                use std::io::Read;
                let mut file = fs::File::open(&path)?;
                let file_stamp = FileStamp::from_file(&file)?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                let store: super::Store = serde_json::from_slice(&bytes)?;
                store.validate()?;
                Ok((file_stamp, std::sync::Arc::new(store)))
            },
        )
        .await
        .map_err(|e| anyhow::anyhow!("Credential cache reload task failed: {e}"))??;
        let mut cache = crate::util::rwlock_write_or_recover(&self.cache);
        if self.generation.load(std::sync::atomic::Ordering::Acquire) == load_gen {
            *cache = Some(Snapshot {
                stamp: new_stamp,
                store: store.clone(),
            });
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
            store: std::sync::Arc::new(crate::auth::Store::default()),
        });

        cached.invalidate();
        assert_eq!(cached.generation.load(Ordering::Acquire), initial_gen + 1);
        assert!(crate::util::rwlock_read_or_recover(&cached.cache).is_none());

        // A stale reload carrying the pre-invalidate generation must not repopulate the cache.
        let mut cache = crate::util::rwlock_write_or_recover(&cached.cache);
        if cached.generation.load(Ordering::Acquire) == initial_gen {
            *cache = Some(Snapshot {
                stamp,
                store: std::sync::Arc::new(crate::auth::Store::default()),
            });
        }
        assert!(cache.is_none());
    }
}
