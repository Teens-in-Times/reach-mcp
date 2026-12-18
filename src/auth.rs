//! Private-transport credentials. This is deliberately not an OAuth authorization server.
use anyhow::{Context, Result, ensure};
use serde::{Deserialize, Serialize};
#[cfg(not(windows))]
use std::time::SystemTime;
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    path::{Path, PathBuf},
    sync::{Arc, RwLock},
};
use subtle::ConstantTimeEq;
use uuid::Uuid;

pub fn now() -> u64 {
    crate::util::now_secs()
}
pub fn secret() -> Result<String> {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).map_err(|e| anyhow::anyhow!("OS randomness failed: {e}"))?;
    Ok(bytes.iter().map(|b| format!("{b:02x}")).collect())
}

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub principal: String,
    pub label: String,
    pub sha256: String,
    pub scopes: Vec<String>,
    #[serde(default)]
    pub roots: Vec<std::path::PathBuf>,
    /// Ignore legacy `profile` field from pre-1.0 `credentials.json` files while keeping
    /// `deny_unknown_fields` active for genuinely unknown keys; omitted on next save.
    #[serde(default, skip_serializing, rename = "profile")]
    _legacy_profile: Option<String>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
}

#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
pub struct Store {
    pub credentials: BTreeMap<String, Credential>,
}

#[derive(Clone, Debug)]
pub struct Principal {
    pub credential_id: String,
    pub id: String,
    pub scopes: Vec<String>,
    pub roots: Vec<std::path::PathBuf>,
}

impl Principal {
    pub fn allows(&self, tool: &str) -> bool {
        let Some(scope) = crate::operation::Operation::scope(tool) else {
            return false;
        };
        if scope.is_empty() {
            return true;
        }
        self.scopes.iter().any(|s| s == scope || s == "*")
    }
    #[cfg(test)]
    pub fn full(id: &str) -> Self {
        Self {
            credential_id: id.into(),
            id: id.into(),
            scopes: vec!["*".into()],
            roots: vec![],
        }
    }
}

impl Store {
    pub fn load(path: &Path) -> Result<Self> {
        Ok(serde_json::from_slice(&fs::read(path)?)?)
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .context("Credential file needs a parent directory")?;
        fs::create_dir_all(parent)?;
        let mut file = tempfile::NamedTempFile::new_in(parent)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| e.error)?;
        Ok(())
    }
    pub fn issue(
        &mut self,
        principal: &str,
        label: &str,
        scopes: Vec<String>,
        ttl: Option<u64>,
    ) -> Result<(String, String)> {
        ensure!(
            !principal.is_empty()
                && principal.len() <= 64
                && principal
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || b"-_.".contains(&b)),
            "principal must be 1-64 ASCII letters, digits, -, _ or ."
        );
        ensure!(
            !scopes.is_empty()
                && scopes
                    .iter()
                    .all(|s| ["*", "read", "write", "exec", "terminal", "tasks"]
                        .contains(&s.as_str())),
            "Unknown or empty scopes"
        );
        ensure!(ttl != Some(0), "TTL must be positive");
        let id = Uuid::new_v4().simple().to_string();
        let token = format!("reach_{id}.{}", secret()?);
        let expires_at = ttl
            .map(|t| now().checked_add(t).context("TTL overflow"))
            .transpose()?;
        self.credentials.insert(
            id.clone(),
            Credential {
                principal: principal.into(),
                label: label.into(),
                sha256: crate::files::hash(token.as_bytes()),
                scopes,
                roots: vec![],
                _legacy_profile: None,
                created_at: now(),
                expires_at,
                revoked: false,
            },
        );
        Ok((id, token))
    }
    pub fn authenticate(&self, token: &str) -> Option<Principal> {
        if token.len() != 103 {
            return None;
        }
        let (id, secret) = token.strip_prefix("reach_")?.split_once('.')?;
        if id.len() != 32
            || secret.len() != 64
            || !id
                .bytes()
                .chain(secret.bytes())
                .all(|b| b.is_ascii_hexdigit())
        {
            return None;
        }
        let c = self.credentials.get(id)?;
        // Unconditionally compute SHA-256 and constant-time comparison before combining
        // with revoked/expiration status so timing does not leak credential state.
        let digest = crate::files::hash(token.as_bytes());
        let hash_ok = bool::from(digest.as_bytes().ct_eq(c.sha256.as_bytes()));
        let active = !c.revoked && !c.expires_at.is_some_and(|t| t <= now());
        if !(hash_ok & active) {
            return None;
        }
        Some(Principal {
            credential_id: id.into(),
            id: c.principal.clone(),
            scopes: c.scopes.clone(),
            roots: c.roots.clone(),
        })
    }
    /// Re-validate an existing credential ID (for long-running Code Mode cells) without needing the raw token.
    pub fn refresh_principal(&self, credential_id: &str) -> Option<Principal> {
        let c = self.credentials.get(credential_id)?;
        if c.revoked || c.expires_at.is_some_and(|t| t <= now()) {
            return None;
        }
        Some(Principal {
            credential_id: credential_id.into(),
            id: c.principal.clone(),
            scopes: c.scopes.clone(),
            roots: c.roots.clone(),
        })
    }
}

#[cfg(windows)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    volume_serial: u32,
    file_index_high: u32,
    file_index_low: u32,
    creation_time: (u32, u32),
    last_write_time: (u32, u32),
    len: u64,
}

#[cfg(windows)]
impl FileStamp {
    fn from_file(file: &fs::File) -> Result<Self> {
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
    fn from_path(path: &Path) -> Result<Self> {
        let file = fs::File::open(path)?;
        Self::from_file(&file)
    }
}

#[cfg(unix)]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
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
    fn from_file(file: &fs::File) -> Result<Self> {
        Ok(Self::from_metadata(&file.metadata()?))
    }
    fn from_path(path: &Path) -> Result<Self> {
        Ok(Self::from_metadata(&fs::metadata(path)?))
    }
}

#[cfg(not(any(unix, windows)))]
#[derive(Clone, Copy, PartialEq, Eq)]
struct FileStamp {
    len: u64,
    modified: Option<SystemTime>,
}

#[cfg(not(any(unix, windows)))]
impl FileStamp {
    fn from_file(file: &fs::File) -> Result<Self> {
        let meta = file.metadata()?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
    fn from_path(path: &Path) -> Result<Self> {
        let meta = fs::metadata(path)?;
        Ok(Self {
            len: meta.len(),
            modified: meta.modified().ok(),
        })
    }
}

struct Snapshot {
    stamp: FileStamp,
    store: Arc<Store>,
}

/// Metadata-validated in-memory credential cache. Hot-reloads immediately whenever
/// `credentials.json` is replaced or modified, while avoiding blocking file reads and
/// JSON parsing on the Tokio hot path.
pub struct CachedStore {
    path: PathBuf,
    cache: RwLock<Option<Snapshot>>,
    reload_lock: tokio::sync::Mutex<()>,
}
impl CachedStore {
    pub fn new(path: PathBuf) -> Self {
        Self {
            path,
            cache: RwLock::new(None),
            reload_lock: tokio::sync::Mutex::new(()),
        }
    }
    pub fn invalidate(&self) {
        *self.cache.write().expect("auth cache") = None;
    }
    pub async fn load(&self) -> Result<Arc<Store>> {
        // Lightweight local identity check avoids a `spawn_blocking` hop on every HTTP request
        // and nested Code Mode tool call while preserving 0 ms hot-reload / revocation visibility.
        let stamp = FileStamp::from_path(&self.path)?;
        if let Some(cached) = self.cache.read().expect("auth cache").as_ref()
            && cached.stamp == stamp
        {
            return Ok(cached.store.clone());
        }
        let _guard = self.reload_lock.lock().await;
        let stamp_now = FileStamp::from_path(&self.path)?;
        if let Some(cached) = self.cache.read().expect("auth cache").as_ref()
            && cached.stamp == stamp_now
        {
            return Ok(cached.store.clone());
        }
        let path = self.path.clone();
        let (new_stamp, store) =
            tokio::task::spawn_blocking(move || -> Result<(FileStamp, Arc<Store>)> {
                let mut file = fs::File::open(&path)?;
                let file_stamp = FileStamp::from_file(&file)?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                let store = Arc::new(serde_json::from_slice::<Store>(&bytes)?);
                Ok((file_stamp, store))
            })
            .await
            .context("Credential cache reload task failed")??;
        *self.cache.write().expect("auth cache") = Some(Snapshot {
            stamp: new_stamp,
            store: store.clone(),
        });
        Ok(store)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hashed_expiring_revocable_identity() {
        let mut s = Store::default();
        let (id, token) = s
            .issue("tui-a", "A", vec!["read".into()], Some(60))
            .unwrap();
        assert!(!serde_json::to_string(&s).unwrap().contains(&token));
        let p = s.authenticate(&token).unwrap();
        assert_eq!(p.id, "tui-a");
        assert!(p.allows("Read"));
        assert!(!p.allows("Run"));
        assert!(!p.allows("Shell"));
        assert!(s.authenticate(&(token.clone() + "x")).is_none());
        s.credentials.get_mut(&id).unwrap().expires_at = Some(now());
        assert!(s.authenticate(&token).is_none());
        s.credentials.get_mut(&id).unwrap().expires_at = None;
        s.credentials.get_mut(&id).unwrap().revoked = true;
        assert!(s.authenticate(&token).is_none());
    }
    #[tokio::test]
    async fn cached_store_serves_hot_and_reloads_on_save() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("credentials.json");
        let mut s = Store::default();
        let (id, token) = s.issue("a", "A", vec!["read".into()], Some(60)).unwrap();
        s.save(&path).unwrap();
        let cache = CachedStore::new(path.clone());
        let first = cache.load().await.unwrap();
        let second = cache.load().await.unwrap();
        assert!(Arc::ptr_eq(&first, &second));
        assert!(first.authenticate(&token).is_some());
        s.credentials.get_mut(&id).unwrap().revoked = true;
        s.save(&path).unwrap();
        let reloaded = cache.load().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &reloaded));
        assert!(reloaded.authenticate(&token).is_none());
    }
    #[tokio::test]
    async fn cached_store_reloads_same_length_back_to_back_root_update_without_sleep() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("credentials.json");
        let root_a = d.path().join("root_aaa");
        let root_b = d.path().join("root_bbb");
        fs::create_dir_all(&root_a).unwrap();
        fs::create_dir_all(&root_b).unwrap();

        let mut s = Store::default();
        let (id, token) = s.issue("a", "A", vec!["read".into()], Some(60)).unwrap();
        s.credentials.get_mut(&id).unwrap().roots = vec![root_a.clone()];
        s.save(&path).unwrap();

        let cache = CachedStore::new(path.clone());
        let first = cache.load().await.unwrap();
        assert_eq!(first.authenticate(&token).unwrap().roots, vec![root_a]);

        // Replace with an equal-length root immediately without sleeping.
        s.credentials.get_mut(&id).unwrap().roots = vec![root_b.clone()];
        s.save(&path).unwrap();

        let second = cache.load().await.unwrap();
        assert!(!Arc::ptr_eq(&first, &second));
        assert_eq!(second.authenticate(&token).unwrap().roots, vec![root_b]);
    }
    #[test]
    fn legacy_profile_field_loads_and_is_stripped_on_save() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("credentials.json");
        let mut s = Store::default();
        let (id, token) = s
            .issue("legacy", "L", vec!["read".into()], Some(60))
            .unwrap();
        let mut json: serde_json::Value = serde_json::to_value(&s).unwrap();
        json["credentials"][&id]["profile"] = serde_json::json!("code");
        fs::write(&path, serde_json::to_vec_pretty(&json).unwrap()).unwrap();

        let loaded = Store::load(&path).unwrap();
        assert!(loaded.authenticate(&token).is_some());
        loaded.save(&path).unwrap();
        let saved: serde_json::Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert!(saved["credentials"][&id].get("profile").is_none());

        // Genuinely unknown fields are still rejected.
        let mut bad = saved;
        bad["credentials"][&id]["bogus"] = serde_json::json!(true);
        fs::write(&path, serde_json::to_vec(&bad).unwrap()).unwrap();
        assert!(Store::load(&path).is_err());
    }
}
