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

/// Compute the lock file path for `path` by appending `.lock` via `OsString`
/// (preserving extensions and non-UTF-8 bytes; e.g. `credentials.json` -> `credentials.json.lock`).
pub fn lock_path_for(path: &Path) -> PathBuf {
    let mut os = path.as_os_str().to_os_string();
    os.push(".lock");
    PathBuf::from(os)
}

/// Acquire an exclusive advisory lock on `lock_path_for(path)` with bounded exponential backoff.
pub fn acquire_file_lock(path: &Path, busy_context: &'static str) -> Result<fs::File> {
    let lock_path = lock_path_for(path);
    if let Some(parent) = lock_path.parent()
        && !parent.as_os_str().is_empty()
    {
        fs::create_dir_all(parent)?;
    }
    let mut opts = fs::OpenOptions::new();
    opts.create(true).truncate(false).read(true).write(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    let file = opts.open(&lock_path)?;
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(2);
    let mut backoff = std::time::Duration::from_millis(10);
    loop {
        match fs2::FileExt::try_lock_exclusive(&file) {
            Ok(()) => return Ok(file),
            Err(_) if std::time::Instant::now() < deadline => {
                std::thread::sleep(backoff);
                backoff = (backoff * 2).min(std::time::Duration::from_millis(100));
            }
            Err(e) => return Err(e).context(busy_context),
        }
    }
}

/// Validate exact bearer token syntax (`len == 103`, `reach_<32hex>.<64hex>`) without touching disk.
pub(crate) fn is_valid_token_format(token: &str) -> bool {
    if token.len() != 103 {
        return false;
    }
    let Some((id, secret)) = token.strip_prefix("reach_").and_then(|s| s.split_once('.')) else {
        return false;
    };
    id.len() == 32
        && secret.len() == 64
        && id
            .bytes()
            .chain(secret.bytes())
            .all(|b| b.is_ascii_hexdigit())
}

#[cfg(windows)]
fn win32_bool(ok: i32) -> std::io::Result<()> {
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

#[cfg(windows)]
struct UserSidBuf {
    _buf: Vec<u64>,
    sid: windows_sys::Win32::Security::PSID,
}

#[cfg(windows)]
fn current_user_sid_buf() -> std::io::Result<UserSidBuf> {
    use windows_sys::Win32::{
        Foundation::{CloseHandle, HANDLE},
        Security::{GetTokenInformation, PSID, TOKEN_QUERY, TOKEN_USER, TokenUser},
        System::Threading::{GetCurrentProcess, OpenProcessToken},
    };

    struct HandleGuard(HANDLE);
    impl Drop for HandleGuard {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    let mut token: HANDLE = std::ptr::null_mut();
    win32_bool(unsafe { OpenProcessToken(GetCurrentProcess(), TOKEN_QUERY, &mut token) })?;
    let _token_guard = HandleGuard(token);

    let mut needed: u32 = 0;
    unsafe {
        GetTokenInformation(token, TokenUser, std::ptr::null_mut(), 0, &mut needed);
    }
    if (needed as usize) < std::mem::size_of::<TOKEN_USER>() {
        return Err(std::io::Error::other(
            "GetTokenInformation size query failed",
        ));
    }
    let mut token_buf = vec![0u64; (needed as usize).div_ceil(std::mem::size_of::<u64>())];
    win32_bool(unsafe {
        GetTokenInformation(
            token,
            TokenUser,
            token_buf.as_mut_ptr().cast(),
            needed,
            &mut needed,
        )
    })?;
    let user = unsafe { &*(token_buf.as_ptr().cast::<TOKEN_USER>()) };
    let sid: PSID = user.User.Sid;
    if sid.is_null() {
        return Err(std::io::Error::other("TokenUser SID was null"));
    }
    Ok(UserSidBuf {
        _buf: token_buf,
        sid,
    })
}

#[cfg(windows)]
fn build_owner_and_system_acl(
    user_sid: windows_sys::Win32::Security::PSID,
) -> std::io::Result<Vec<u32>> {
    use windows_sys::Win32::{
        Security::{
            ACCESS_ALLOWED_ACE, ACL, ACL_REVISION, AddAccessAllowedAce, CreateWellKnownSid,
            EqualSid, GetLengthSid, InitializeAcl, PSID, SECURITY_MAX_SID_SIZE, WinLocalSystemSid,
        },
        Storage::FileSystem::FILE_ALL_ACCESS,
    };

    let mut sys_sid_buf = [0u64; (SECURITY_MAX_SID_SIZE as usize).div_ceil(8)];
    let mut sys_sid_len = SECURITY_MAX_SID_SIZE;
    let sys_sid: PSID = sys_sid_buf.as_mut_ptr().cast();
    win32_bool(unsafe {
        CreateWellKnownSid(
            WinLocalSystemSid,
            std::ptr::null_mut(),
            sys_sid,
            &mut sys_sid_len,
        )
    })?;

    let user_sid_len = unsafe { GetLengthSid(user_sid) } as usize;
    let same_sid = unsafe { EqualSid(user_sid, sys_sid) } != 0;
    let ace_overhead = std::mem::size_of::<ACCESS_ALLOWED_ACE>() - std::mem::size_of::<u32>();
    let acl_bytes = std::mem::size_of::<ACL>()
        + ace_overhead
        + user_sid_len
        + if same_sid {
            0
        } else {
            ace_overhead + (sys_sid_len as usize)
        };
    let mut acl_buf = vec![0u32; acl_bytes.div_ceil(4)];
    let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();
    win32_bool(unsafe { InitializeAcl(acl_ptr, (acl_buf.len() * 4) as u32, ACL_REVISION) })?;
    win32_bool(unsafe { AddAccessAllowedAce(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, user_sid) })?;
    if !same_sid {
        win32_bool(unsafe {
            AddAccessAllowedAce(acl_ptr, ACL_REVISION, FILE_ALL_ACCESS, sys_sid)
        })?;
    }
    Ok(acl_buf)
}

#[cfg(windows)]
fn create_owner_only_file_windows(
    path: &Path,
    desired_access: u32,
    share_mode: u32,
) -> std::io::Result<fs::File> {
    use std::os::windows::{ffi::OsStrExt, io::FromRawHandle};
    use windows_sys::Win32::{
        Foundation::INVALID_HANDLE_VALUE,
        Security::{
            ACL, InitializeSecurityDescriptor, PSECURITY_DESCRIPTOR, SE_DACL_PROTECTED,
            SECURITY_ATTRIBUTES, SECURITY_DESCRIPTOR, SetSecurityDescriptorControl,
            SetSecurityDescriptorDacl,
        },
        Storage::FileSystem::{CREATE_NEW, CreateFileW, FILE_ATTRIBUTE_NORMAL},
    };

    const SECURITY_DESCRIPTOR_REVISION: u32 = 1;

    let user_sid = current_user_sid_buf()?;
    let mut acl_buf = build_owner_and_system_acl(user_sid.sid)?;
    let acl_ptr = acl_buf.as_mut_ptr().cast::<ACL>();

    let mut sd: SECURITY_DESCRIPTOR = unsafe { std::mem::zeroed() };
    let sd_ptr: PSECURITY_DESCRIPTOR = (&mut sd as *mut SECURITY_DESCRIPTOR).cast();
    win32_bool(unsafe { InitializeSecurityDescriptor(sd_ptr, SECURITY_DESCRIPTOR_REVISION) })?;
    win32_bool(unsafe { SetSecurityDescriptorDacl(sd_ptr, 1, acl_ptr, 0) })?;
    win32_bool(unsafe {
        SetSecurityDescriptorControl(sd_ptr, SE_DACL_PROTECTED, SE_DACL_PROTECTED)
    })?;

    let sa = SECURITY_ATTRIBUTES {
        nLength: std::mem::size_of::<SECURITY_ATTRIBUTES>() as u32,
        lpSecurityDescriptor: sd_ptr,
        bInheritHandle: 0,
    };
    let path_w: Vec<u16> = path
        .as_os_str()
        .encode_wide()
        .chain(std::iter::once(0))
        .collect();
    let handle = unsafe {
        CreateFileW(
            path_w.as_ptr(),
            desired_access,
            share_mode,
            &sa,
            CREATE_NEW,
            FILE_ATTRIBUTE_NORMAL,
            std::ptr::null_mut(),
        )
    };
    if handle == INVALID_HANDLE_VALUE {
        return Err(std::io::Error::last_os_error());
    }
    Ok(unsafe { fs::File::from_raw_handle(handle) })
}

/// Atomically create a brand-new file restricted to the current user (Unix `0o600`;
/// Windows protected DACL for current user + SYSTEM with `share_mode(0)`).
pub fn create_owner_only_file(path: &Path) -> std::io::Result<fs::File> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{FILE_GENERIC_WRITE, FILE_SHARE_NONE};
        create_owner_only_file_windows(path, FILE_GENERIC_WRITE, FILE_SHARE_NONE)
    }
    #[cfg(not(any(unix, windows)))]
    {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(path)
    }
}

/// Atomically create a `NamedTempFile` in `parent` with owner-only permissions before writing.
pub(crate) fn create_owner_only_temp_file(
    parent: &Path,
) -> std::io::Result<tempfile::NamedTempFile> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        tempfile::Builder::new().make_in(parent, |path| {
            fs::OpenOptions::new()
                .read(true)
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(path)
        })
    }
    #[cfg(windows)]
    {
        use windows_sys::Win32::Storage::FileSystem::{
            FILE_GENERIC_READ, FILE_GENERIC_WRITE, FILE_SHARE_DELETE,
        };
        tempfile::Builder::new().make_in(parent, |path| {
            create_owner_only_file_windows(
                path,
                FILE_GENERIC_READ | FILE_GENERIC_WRITE,
                FILE_SHARE_DELETE,
            )
        })
    }
    #[cfg(not(any(unix, windows)))]
    {
        tempfile::NamedTempFile::new_in(parent)
    }
}

pub use crate::types::PathMode;

#[derive(Clone, Serialize, Deserialize, Debug)]
#[serde(deny_unknown_fields)]
pub struct Credential {
    pub principal: String,
    pub label: String,
    pub sha256: String,
    pub scopes: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub path_mode: Option<PathMode>,
    #[serde(default)]
    pub roots: Vec<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub denied_paths: Vec<std::path::PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub default_cwd: Option<PathBuf>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mode: Option<crate::types::PromptMode>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub surface: Option<crate::types::ToolSurface>,
    /// Ignore legacy `profile` field from pre-1.0 `credentials.json` files while keeping
    /// `deny_unknown_fields` active for genuinely unknown keys; omitted on next save.
    #[serde(default, skip_serializing, rename = "profile")]
    _legacy_profile: Option<String>,
    pub created_at: u64,
    pub expires_at: Option<u64>,
    #[serde(default)]
    pub revoked: bool,
}

impl Credential {
    pub fn effective_path_mode(&self) -> PathMode {
        if let Some(mode) = self.path_mode {
            return mode;
        }
        if !self.roots.is_empty() {
            PathMode::Allow
        } else if !self.denied_paths.is_empty() {
            PathMode::Deny
        } else {
            PathMode::Allow
        }
    }
    fn is_active(&self) -> bool {
        !self.revoked && !self.expires_at.is_some_and(|t| t <= now())
    }
    fn to_principal(&self, credential_id: &str) -> Principal {
        Principal {
            credential_id: credential_id.into(),
            id: self.principal.clone(),
            scopes: self.scopes.clone(),
            path_mode: self.effective_path_mode(),
            roots: self.roots.clone(),
            denied_paths: self.denied_paths.clone(),
            default_cwd: self.default_cwd.clone(),
            request_default_cwd: None,
            prompt_mode: self.mode,
            request_prompt_mode: None,
            tool_surface: self.surface,
            request_tool_surface: None,
        }
    }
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
    pub path_mode: PathMode,
    pub roots: Vec<std::path::PathBuf>,
    pub denied_paths: Vec<std::path::PathBuf>,
    pub default_cwd: Option<PathBuf>,
    pub request_default_cwd: Option<PathBuf>,
    pub prompt_mode: Option<crate::types::PromptMode>,
    pub request_prompt_mode: Option<crate::types::PromptMode>,
    pub tool_surface: Option<crate::types::ToolSurface>,
    pub request_tool_surface: Option<crate::types::ToolSurface>,
}

impl Principal {
    pub fn has_scope(&self, scope: &str) -> bool {
        scope.is_empty() || self.scopes.iter().any(|s| s == scope || s == "*")
    }
    pub fn allows(&self, tool: &str) -> bool {
        let Some(kind) = crate::operation::OperationKind::from_name(tool) else {
            return false;
        };
        kind.allows_scopes(&self.scopes)
    }
    #[cfg(test)]
    pub fn full(id: &str) -> Self {
        Self {
            credential_id: id.into(),
            id: id.into(),
            scopes: vec!["*".into()],
            path_mode: PathMode::All,
            roots: vec![],
            denied_paths: vec![],
            default_cwd: None,
            request_default_cwd: None,
            prompt_mode: None,
            request_prompt_mode: None,
            tool_surface: None,
            request_tool_surface: None,
        }
    }
}

impl Store {
    pub fn load(path: &Path) -> Result<Self> {
        let store: Self = serde_json::from_slice(&fs::read(path)?)?;
        store.validate()?;
        Ok(store)
    }
    pub fn validate(&self) -> Result<()> {
        for (id, cred) in &self.credentials {
            if cred.revoked {
                continue;
            }
            for p in &cred.roots {
                ensure!(
                    p.is_absolute(),
                    "Credential '{id}' roots entry must be absolute: {}",
                    p.display()
                );
            }
            for p in &cred.denied_paths {
                ensure!(
                    p.is_absolute(),
                    "Credential '{id}' denied_paths entry must be absolute: {}",
                    p.display()
                );
            }
            if let Some(cwd) = &cred.default_cwd {
                ensure!(
                    cwd.is_absolute(),
                    "Credential '{id}' default_cwd must be absolute: {}",
                    cwd.display()
                );
            }
            match cred.path_mode {
                Some(PathMode::All) => {
                    ensure!(
                        cred.roots.is_empty() && cred.denied_paths.is_empty(),
                        "Credential '{id}' with path_mode 'all' must have empty roots and denied_paths"
                    );
                }
                Some(PathMode::Deny) => {
                    ensure!(
                        cred.roots.is_empty() && !cred.denied_paths.is_empty(),
                        "Credential '{id}' with path_mode 'deny' must have empty roots and non-empty denied_paths"
                    );
                }
                Some(PathMode::Allow) => {
                    ensure!(
                        cred.denied_paths.is_empty(),
                        "Credential '{id}' with path_mode 'allow' must have empty denied_paths"
                    );
                }
                None => {
                    anyhow::ensure!(
                        cred.roots.is_empty() || cred.denied_paths.is_empty(),
                        "Credential {id} omits path_mode but sets both roots and denied_paths"
                    );
                }
            }
        }
        Ok(())
    }
    pub fn save(&self, path: &Path) -> Result<()> {
        let parent = path
            .parent()
            .context("Credential file needs a parent directory")?;
        fs::create_dir_all(parent)?;
        let mut file = create_owner_only_temp_file(parent)?;
        file.write_all(&serde_json::to_vec_pretty(self)?)?;
        file.as_file().sync_all()?;
        file.persist(path).map_err(|e| e.error)?;
        #[cfg(unix)]
        {
            let sync_dir = if parent.as_os_str().is_empty() {
                Path::new(".")
            } else {
                parent
            };
            let _ = fs::File::open(sync_dir).and_then(|dir| dir.sync_all());
        }
        Ok(())
    }
    pub fn set_default_cwd(
        &mut self,
        credential_id: &str,
        default_cwd: Option<PathBuf>,
    ) -> Result<()> {
        if let Some(ref cwd) = default_cwd {
            ensure!(
                cwd.is_absolute(),
                "Credential '{credential_id}' default_cwd must be absolute: {}",
                cwd.display()
            );
        }
        let cred = self
            .credentials
            .get_mut(credential_id)
            .with_context(|| format!("Credential '{credential_id}' not found"))?;
        cred.default_cwd = default_cwd;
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
                sha256: crate::util::hash(token.as_bytes()),
                scopes,
                path_mode: Some(PathMode::Allow),
                roots: vec![],
                denied_paths: vec![],
                default_cwd: None,
                mode: None,
                surface: None,
                _legacy_profile: None,
                created_at: now(),
                expires_at,
                revoked: false,
            },
        );
        Ok((id, token))
    }
    pub fn authenticate(&self, token: &str) -> Option<Principal> {
        if !is_valid_token_format(token) {
            return None;
        }
        let (id, _) = token.strip_prefix("reach_")?.split_once('.')?;
        let c = self.credentials.get(id)?;
        // Unconditionally compute SHA-256 and constant-time comparison before combining
        // with revoked/expiration status so timing does not leak credential state.
        let digest = crate::util::hash(token.as_bytes());
        let hash_ok = bool::from(digest.as_bytes().ct_eq(c.sha256.as_bytes()));
        let active = c.is_active();
        if !(hash_ok & active) {
            return None;
        }
        Some(c.to_principal(id))
    }
    /// Re-validate an existing credential ID (for long-running Code Mode cells) without needing the raw token.
    pub fn refresh_principal(&self, credential_id: &str) -> Option<Principal> {
        let c = self.credentials.get(credential_id)?;
        if !c.is_active() {
            return None;
        }
        Some(c.to_principal(credential_id))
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
        *crate::util::rwlock_write_or_recover(&self.cache) = None;
    }
    fn get_if_fresh(&self) -> Result<Option<Arc<Store>>> {
        let stamp = FileStamp::from_path(&self.path)?;
        Ok(crate::util::rwlock_read_or_recover(&self.cache)
            .as_ref()
            .filter(|cached| cached.stamp == stamp)
            .map(|cached| cached.store.clone()))
    }
    pub async fn load(&self) -> Result<Arc<Store>> {
        // Lightweight local identity check avoids a `spawn_blocking` hop on every HTTP request
        // and nested Code Mode tool call while preserving 0 ms hot-reload / revocation visibility.
        if let Some(store) = self.get_if_fresh()? {
            return Ok(store);
        }
        let _guard = self.reload_lock.lock().await;
        if let Some(store) = self.get_if_fresh()? {
            return Ok(store);
        }
        let path = self.path.clone();
        let (new_stamp, store) =
            tokio::task::spawn_blocking(move || -> Result<(FileStamp, Arc<Store>)> {
                let mut file = fs::File::open(&path)?;
                let file_stamp = FileStamp::from_file(&file)?;
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)?;
                let store: Store = serde_json::from_slice(&bytes)?;
                store.validate()?;
                Ok((file_stamp, Arc::new(store)))
            })
            .await
            .context("Credential cache reload task failed")??;
        *crate::util::rwlock_write_or_recover(&self.cache) = Some(Snapshot {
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

    #[test]
    fn lock_path_for_appends_lock_suffix_preserving_extension() {
        assert_eq!(
            lock_path_for(Path::new("/var/reach/credentials.json")),
            PathBuf::from("/var/reach/credentials.json.lock")
        );
        assert_eq!(
            lock_path_for(Path::new("/var/reach/credentials")),
            PathBuf::from("/var/reach/credentials.lock")
        );
        assert_eq!(
            lock_path_for(Path::new("/var/reach/login-tickets.json")),
            PathBuf::from("/var/reach/login-tickets.json.lock")
        );
    }

    #[test]
    fn acquire_file_lock_waits_and_acquires_after_release() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("credentials.json");
        let guard = acquire_file_lock(&target, "busy").unwrap();
        assert!(lock_path_for(&target).exists());
        let target_clone = target.clone();
        let handle = std::thread::spawn(move || {
            let _g = acquire_file_lock(&target_clone, "busy").unwrap();
        });
        std::thread::sleep(std::time::Duration::from_millis(40));
        drop(guard);
        handle.join().unwrap();
    }

    #[test]
    fn token_format_validation_accepts_only_exact_reach_hex_tokens() {
        let valid = format!("reach_{}.{}", "a".repeat(32), "0".repeat(64));
        assert!(is_valid_token_format(&valid));
        assert!(!is_valid_token_format(""));
        assert!(!is_valid_token_format("short"));
        assert!(!is_valid_token_format(&format!(
            "other_{}.{}",
            "a".repeat(32),
            "0".repeat(64)
        )));
        assert!(!is_valid_token_format(&format!(
            "reach_{}.{}",
            "g".repeat(32),
            "0".repeat(64)
        )));
        assert!(!is_valid_token_format(&format!(
            "reach_{}.{}",
            "a".repeat(31),
            "0".repeat(65)
        )));
    }

    #[cfg(unix)]
    #[test]
    fn owner_only_file_and_store_save_use_atomic_0o600() {
        use std::os::unix::fs::PermissionsExt;

        let d = tempfile::tempdir().unwrap();
        let token_path = d.path().join("token.secret");
        {
            let mut f = create_owner_only_file(&token_path).unwrap();
            f.write_all(b"secret").unwrap();
        }
        let mode = fs::metadata(&token_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(
            mode, 0o600,
            "token file must be created atomically as 0o600"
        );
        // Re-creating an existing path fails with AlreadyExists and leaves original intact.
        let err = create_owner_only_file(&token_path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read(&token_path).unwrap(), b"secret");

        let creds_path = d.path().join("credentials.json");
        Store::default().save(&creds_path).unwrap();
        let creds_mode = fs::metadata(&creds_path).unwrap().permissions().mode() & 0o777;
        assert_eq!(creds_mode, 0o600, "credentials.json must be saved as 0o600");
    }

    #[cfg(windows)]
    #[test]
    fn windows_owner_only_file_uses_share_none_and_store_save_succeeds() {
        let d = tempfile::tempdir().unwrap();
        let token_path = d.path().join("token.secret");
        {
            let mut f = create_owner_only_file(&token_path).unwrap();
            // FILE_SHARE_NONE must reject any concurrent reader while open.
            assert!(
                fs::File::open(&token_path).is_err(),
                "concurrent reader must be blocked while owner-only token file is open"
            );
            f.write_all(b"secret").unwrap();
        }
        assert_eq!(fs::read(&token_path).unwrap(), b"secret");
        let err = create_owner_only_file(&token_path).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::AlreadyExists);

        let creds_path = d.path().join("credentials.json");
        Store::default().save(&creds_path).unwrap();
        assert!(Store::load(&creds_path).is_ok());
    }

    #[test]
    fn path_mode_defaults_and_legacy_json_compatibility() {
        let mut store = Store::default();
        let (id, tok) = store
            .issue("default-cred", "Default", vec!["*".into()], Some(600))
            .unwrap();
        assert_eq!(
            store.credentials[&id].path_mode,
            Some(PathMode::Allow),
            "Store::issue must explicitly default to fail-closed PathMode::Allow"
        );
        assert_eq!(
            store.credentials[&id].effective_path_mode(),
            PathMode::Allow
        );
        let p = store.authenticate(&tok).unwrap();
        assert_eq!(p.path_mode, PathMode::Allow);
        assert!(p.roots.is_empty());
        assert!(p.denied_paths.is_empty());

        // Legacy credentials.json without `path_mode` and non-empty `roots` -> Allow.
        let legacy_allow: Credential = serde_json::from_value(serde_json::json!({
            "principal": "legacy",
            "label": "Legacy",
            "sha256": "0".repeat(64),
            "scopes": ["read"],
            "roots": ["/tmp/work"],
            "created_at": 1,
            "expires_at": null,
            "revoked": false
        }))
        .unwrap();
        assert_eq!(legacy_allow.effective_path_mode(), PathMode::Allow);

        // Legacy credentials.json without `path_mode` and empty `roots`/`denied_paths` -> Allow (fail-closed).
        let legacy_empty: Credential = serde_json::from_value(serde_json::json!({
            "principal": "legacy-empty",
            "label": "Legacy Empty",
            "sha256": "0".repeat(64),
            "scopes": ["*"],
            "roots": [],
            "created_at": 1,
            "expires_at": null,
            "revoked": false
        }))
        .unwrap();
        assert_eq!(legacy_empty.effective_path_mode(), PathMode::Allow);

        // Explicit `all` mode resolves to PathMode::All.
        let explicit_all: Credential = serde_json::from_value(serde_json::json!({
            "principal": "yolo",
            "label": "YOLO",
            "sha256": "0".repeat(64),
            "scopes": ["*"],
            "path_mode": "all",
            "roots": [],
            "created_at": 1,
            "expires_at": null,
            "revoked": false
        }))
        .unwrap();
        assert_eq!(explicit_all.effective_path_mode(), PathMode::All);

        // Explicit deny mode with denied_paths and prompt mode override.
        let deny_cred: Credential = serde_json::from_value(serde_json::json!({
            "principal": "denier",
            "label": "Denier",
            "sha256": "0".repeat(64),
            "scopes": ["*"],
            "path_mode": "deny",
            "denied_paths": ["/tmp/secret"],
            "mode": "remote",
            "created_at": 1,
            "expires_at": null,
            "revoked": false
        }))
        .unwrap();
        assert_eq!(deny_cred.effective_path_mode(), PathMode::Deny);
        assert_eq!(deny_cred.mode, Some(crate::types::PromptMode::Remote));
    }

    #[test]
    fn store_validate_enforces_path_mode_invariants_and_absolute_paths() {
        let abs = std::env::temp_dir().join("reach-abs");
        let make_store = |cred: Credential| {
            let mut s = Store::default();
            s.credentials.insert("c1".into(), cred);
            s
        };
        let base = |path_mode, roots, denied_paths, revoked| Credential {
            principal: "p".into(),
            label: "L".into(),
            sha256: "0".repeat(64),
            scopes: vec!["*".into()],
            path_mode,
            roots,
            denied_paths,
            default_cwd: None,
            mode: None,
            surface: None,
            _legacy_profile: None,
            created_at: 1,
            expires_at: None,
            revoked,
        };

        // Valid states.
        assert!(
            make_store(base(Some(PathMode::All), vec![], vec![], false))
                .validate()
                .is_ok()
        );
        assert!(
            make_store(base(Some(PathMode::Allow), vec![], vec![], false))
                .validate()
                .is_ok()
        );
        assert!(
            make_store(base(
                Some(PathMode::Allow),
                vec![abs.clone()],
                vec![],
                false
            ))
            .validate()
            .is_ok()
        );
        assert!(
            make_store(base(Some(PathMode::Deny), vec![], vec![abs.clone()], false))
                .validate()
                .is_ok()
        );

        // Revoked credentials are skipped during validation.
        assert!(
            make_store(base(
                Some(PathMode::All),
                vec![PathBuf::from("relative")],
                vec![abs.clone()],
                true
            ))
            .validate()
            .is_ok()
        );

        // Invalid combinations.
        assert!(
            make_store(base(Some(PathMode::All), vec![abs.clone()], vec![], false))
                .validate()
                .is_err()
        );
        assert!(
            make_store(base(Some(PathMode::All), vec![], vec![abs.clone()], false))
                .validate()
                .is_err()
        );
        assert!(
            make_store(base(
                Some(PathMode::Deny),
                vec![abs.clone()],
                vec![abs.clone()],
                false
            ))
            .validate()
            .is_err()
        );
        assert!(
            make_store(base(Some(PathMode::Deny), vec![], vec![], false))
                .validate()
                .is_err()
        );
        assert!(
            make_store(base(
                Some(PathMode::Allow),
                vec![],
                vec![abs.clone()],
                false
            ))
            .validate()
            .is_err()
        );

        // Relative paths rejected.
        assert!(
            make_store(base(
                Some(PathMode::Allow),
                vec![PathBuf::from("rel/root")],
                vec![],
                false
            ))
            .validate()
            .is_err()
        );
        assert!(
            make_store(base(
                Some(PathMode::Deny),
                vec![],
                vec![PathBuf::from("rel/deny")],
                false
            ))
            .validate()
            .is_err()
        );

        // Store::load() invokes validate().
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("credentials.json");
        let bad = make_store(base(Some(PathMode::All), vec![abs], vec![], false));
        bad.save(&path).unwrap();
        assert!(Store::load(&path).is_err());
    }

    #[tokio::test]
    async fn cached_store_load_rejects_invalid_policy_combination() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("credentials.json");
        let abs = d.path().join("secret");
        let mut s = Store::default();
        let (id, _) = s
            .issue("bad-policy", "Bad", vec!["*".into()], Some(60))
            .unwrap();
        s.save(&path).unwrap();

        let cache = CachedStore::new(path.clone());
        assert!(cache.load().await.is_ok());

        // Mutate on disk to an illegal policy (`path_mode: "all"` + non-empty `denied_paths`).
        let cred = s.credentials.get_mut(&id).unwrap();
        cred.path_mode = Some(PathMode::All);
        cred.denied_paths = vec![abs];
        s.save(&path).unwrap();

        assert!(
            cache.load().await.is_err(),
            "CachedStore::load must validate deserialized Store on hot-reload"
        );
    }

    #[tokio::test]
    async fn cached_store_recovers_after_rwlock_poison() {
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("credentials.json");
        let mut s = Store::default();
        let (_, token) = s
            .issue("poison-test", "P", vec!["read".into()], Some(60))
            .unwrap();
        s.save(&path).unwrap();

        let cache = Arc::new(CachedStore::new(path));
        let first = cache.load().await.unwrap();
        assert!(first.authenticate(&token).is_some());

        let poison_target = Arc::clone(&cache);
        let handle = std::thread::spawn(move || {
            let _guard = poison_target.cache.write().unwrap();
            panic!("intentional poison");
        });
        assert!(handle.join().is_err());
        assert!(cache.cache.is_poisoned());

        let loaded = cache.load().await.unwrap();
        assert!(loaded.authenticate(&token).is_some());
        cache.invalidate();
        let reloaded = cache.load().await.unwrap();
        assert!(reloaded.authenticate(&token).is_some());
        assert!(!cache.cache.is_poisoned());
    }

    #[test]
    fn credential_default_cwd_validates_serializes_and_passes_through() {
        let mut s = Store::default();
        let (id, token) = s
            .issue("cwd-agent", "CWD", vec!["read".into()], Some(60))
            .unwrap();
        let raw = serde_json::to_value(&s).unwrap();
        assert!(
            raw["credentials"][&id].get("default_cwd").is_none(),
            "None default_cwd must be omitted from JSON"
        );

        let abs = std::env::temp_dir().join("reach-cred-cwd");
        s.set_default_cwd(&id, Some(abs.clone())).unwrap();
        s.validate().unwrap();
        let p = s.authenticate(&token).unwrap();
        assert_eq!(p.default_cwd.as_deref(), Some(abs.as_path()));
        assert!(p.request_default_cwd.is_none());

        let p_ref = s.refresh_principal(&id).unwrap();
        assert_eq!(p_ref.default_cwd.as_deref(), Some(abs.as_path()));
        assert!(p_ref.request_default_cwd.is_none());

        let raw_set = serde_json::to_value(&s).unwrap();
        assert_eq!(
            raw_set["credentials"][&id]["default_cwd"],
            serde_json::json!(abs)
        );

        // Relative path rejected by both set_default_cwd and validate().
        assert!(
            s.set_default_cwd(&id, Some(PathBuf::from("relative/dir")))
                .is_err()
        );
        s.credentials.get_mut(&id).unwrap().default_cwd = Some(PathBuf::from("relative/dir"));
        assert!(s.validate().is_err());

        // Clearing works and validates.
        s.set_default_cwd(&id, None).unwrap();
        s.validate().unwrap();
        assert!(s.authenticate(&token).unwrap().default_cwd.is_none());
        assert!(s.set_default_cwd("missing", None).is_err());
    }
}
