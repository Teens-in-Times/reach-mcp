//! File plans and commits share one version check and one truthful receipt model.
//! Windows holds non-sharing handles through commit and rollback. Existing files
//! are updated through those handles; this is NOT crash-atomic replacement.
use crate::{
    config::Durability,
    error::{Code, Failure, Result},
    files::hash,
};
use serde::{Deserialize, Serialize};
use std::{
    collections::HashSet,
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Component, Path, PathBuf},
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);
static TMP_NONCE: OnceLock<u64> = OnceLock::new();

pub(crate) fn fast_temp_path(dir: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let nonce = *TMP_NONCE.get_or_init(|| uuid::Uuid::new_v4().as_u128() as u64);
    dir.join(format!(".reach-tmp-{pid}-{nonce:016x}-{seq}"))
}

pub(crate) fn create_temp_file(dir: &Path) -> std::io::Result<(PathBuf, File)> {
    for attempt in 0..16 {
        let path = fast_temp_path(dir);
        match OpenOptions::new().write(true).create_new(true).open(&path) {
            Ok(file) => return Ok((path, file)),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists && attempt < 15 => continue,
            Err(e) => return Err(e),
        }
    }
    unreachable!()
}

struct TempPathGuard(Option<PathBuf>);
impl TempPathGuard {
    fn new(path: PathBuf) -> Self {
        Self(Some(path))
    }
    fn disarm(&mut self) {
        self.0 = None;
    }
}
impl Drop for TempPathGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub const MAX_FILE: usize = 16 * 1024 * 1024;
pub struct Change {
    pub path: PathBuf,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
}

fn normalize_target_key(path: &Path) -> String {
    let mut clean = PathBuf::new();
    for part in path.components() {
        match part {
            Component::CurDir => {}
            Component::ParentDir => {
                clean.pop();
            }
            _ => clean.push(part.as_os_str()),
        }
    }
    if cfg!(windows) {
        let mut s = clean.to_string_lossy().replace('/', "\\");
        if let Some(rest) = s.strip_prefix(r"\\?\") {
            if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("UNC\\") {
                s = format!(r"\\{}", &rest[4..]);
            } else {
                s = rest.to_owned();
            }
        }
        s.to_lowercase()
    } else if cfg!(target_os = "macos") {
        clean.to_string_lossy().to_lowercase()
    } else {
        clean.to_string_lossy().into_owned()
    }
}

pub fn validate(changes: &[Change]) -> Result<()> {
    if changes.is_empty()
        || changes.len() > 100
        || changes
            .iter()
            .map(|c| c.path.as_os_str().len())
            .sum::<usize>()
            > 32000
        || changes
            .iter()
            .map(|c| c.before.as_ref().map_or(0, Vec::len) + c.after.as_ref().map_or(0, Vec::len))
            .sum::<usize>()
            > 64 * 1024 * 1024
    {
        return Err(Failure::invalid(
            "Change set exceeds 100 files, 32 KiB of paths, or 64 MiB of contents",
        ));
    }
    let mut seen = HashSet::with_capacity(changes.len());
    for c in changes {
        if !c.path.is_absolute() {
            return Err(Failure::invalid(
                "Change targets must be absolute local paths",
            ));
        }
        if !seen.insert(normalize_target_key(&c.path)) {
            return Err(Failure::invalid(format!(
                "Duplicate target path in change set: {}",
                c.path.display()
            )));
        }
        if fs::symlink_metadata(&c.path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Mutation target is a symbolic link",
                "Use its explicit workspace target path; link deletion/replacement requires an explicit filesystem command.",
            ));
        }
        if c.before.as_ref().is_some_and(|b| b.len() > MAX_FILE)
            || c.after.as_ref().is_some_and(|b| b.len() > MAX_FILE)
        {
            return Err(Failure::invalid("File exceeds 16 MiB"));
        }
        text(c.before.as_deref().unwrap_or_default())?;
        text(c.after.as_deref().unwrap_or_default())?;
    }
    Ok(())
}
#[derive(Debug, Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Planned,
    Applied,
    NotAttempted,
    Failed,
    RolledBack,
    RollbackFailed,
}
use crate::util::{is_false, is_zero};
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct FileReceipt {
    pub path: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before_sha256: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sha256: Option<String>,
    pub outcome: Outcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub diff: String,
    #[serde(default, skip_serializing_if = "is_false")]
    pub diff_truncated: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub added_lines: usize,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub removed_lines: usize,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Receipt {
    pub preview: bool,
    pub success: bool,
    #[serde(default, skip_serializing_if = "is_false")]
    pub crash_atomic: bool,
    pub files: Vec<FileReceipt>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<Failure>,
    /// Effective `cwd` for wire path relativization (never persisted in journals or job records).
    #[serde(skip)]
    pub cwd: Option<PathBuf>,
}

pub fn text(bytes: &[u8]) -> Result<&str> {
    let s = std::str::from_utf8(bytes).map_err(|_|Failure::new(Code::UnsupportedEncoding,"Expected UTF-8 text (UTF-8 BOM is preserved); UTF-16 and binary data are not rewritten", "Convert the file deliberately with an appropriate encoding tool."))?;
    if memchr::memchr(0, bytes).is_some() {
        return Err(Failure::new(
            Code::UnsupportedEncoding,
            "Text contains NUL bytes",
            "Use an explicit binary/encoding tool.",
        ));
    }
    Ok(s)
}
pub fn bytes(path: &Path) -> Result<Option<Vec<u8>>> {
    match File::open(path) {
        Ok(mut f) => {
            let cap = f
                .metadata()
                .ok()
                .map_or(0, |m| (m.len() as usize).min(MAX_FILE + 1));
            let mut b = Vec::with_capacity(cap);
            std::io::Read::by_ref(&mut f)
                .take(MAX_FILE as u64 + 1)
                .read_to_end(&mut b)?;
            if b.len() > MAX_FILE {
                return Err(Failure::invalid("File exceeds 16 MiB"));
            }
            Ok(Some(b))
        }
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(e) if exclusive(&e) => Err(exclusively_held()),
        Err(e) => Err(e.into()),
    }
}

/// Read up to `MAX_FILE` bytes without following a leaf symbolic link or reparse point.
pub(crate) fn bytes_no_follow_leaf(path: &Path) -> Result<Option<Vec<u8>>> {
    let mut opts = OpenOptions::new();
    opts.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        if O_NOFOLLOW != 0 {
            opts.custom_flags(O_NOFOLLOW);
        }
    }
    #[cfg(windows)]
    {
        use std::os::windows::fs::OpenOptionsExt;
        use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
        opts.custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
    }
    let mut f = match opts.open(path) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        #[cfg(unix)]
        Err(e)
            if is_eloop(&e)
                || fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink()) =>
        {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Target path is a symbolic link",
                "Use its explicit workspace target path instead of a symbolic link.",
            ));
        }
        Err(e) if exclusive(&e) => return Err(exclusively_held()),
        Err(e) => return Err(e.into()),
    };
    #[cfg(windows)]
    {
        use std::os::windows::io::AsRawHandle;
        use windows_sys::Win32::Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, GetFileInformationByHandle,
        };
        let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe { GetFileInformationByHandle(f.as_raw_handle() as _, &mut info) } == 0 {
            return Err(std::io::Error::last_os_error().into());
        }
        if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Target path is a symbolic link or reparse point",
                "Use its explicit workspace target path instead of a symbolic link.",
            ));
        }
    }
    let cap = f
        .metadata()
        .ok()
        .map_or(0, |m| (m.len() as usize).min(MAX_FILE + 1));
    let mut b = Vec::with_capacity(cap);
    std::io::Read::by_ref(&mut f)
        .take(MAX_FILE as u64 + 1)
        .read_to_end(&mut b)?;
    if b.len() > MAX_FILE {
        return Err(Failure::invalid("File exceeds 16 MiB"));
    }
    Ok(Some(b))
}
/// Windows sharing/lock violations mean another handle (typically a Reach commit's
/// exclusive handle) currently owns the file. Unix errno 32/33 are unrelated errors.
#[cfg(windows)]
pub(crate) fn exclusive(e: &std::io::Error) -> bool {
    matches!(e.raw_os_error(), Some(32 | 33))
}
#[cfg(not(windows))]
pub(crate) fn exclusive(_: &std::io::Error) -> bool {
    false
}
pub(crate) fn exclusively_held() -> Failure {
    Failure::new(
        Code::Conflict,
        "File is held by an exclusive handle, likely a concurrent commit",
        "Retry after the commit finishes; inspect Tasks for the owning task.",
    )
}
pub const SHORT_HASH_LEN: usize = 8;
pub const WIRE_HASH_LEN: usize = 16;

pub fn short_hash(full: &str) -> &str {
    &full[..full.len().min(SHORT_HASH_LEN)]
}

pub fn wire_hash(full: &str) -> &str {
    &full[..full.len().min(WIRE_HASH_LEN)]
}
/// Verify optimistic-concurrency version guard. Accepts either a full 64-char SHA-256
/// or a short 8+ hex character prefix (32+ bits of entropy).
pub fn verify(expected: &str, bytes: &[u8]) -> Result<()> {
    let actual = hash(bytes);
    let expected = expected.trim();
    let matches = (SHORT_HASH_LEN..=64).contains(&expected.len())
        && expected.bytes().all(|b| b.is_ascii_hexdigit())
        && actual.starts_with(&expected.to_ascii_lowercase());
    if !matches {
        return Err(Failure::conflict(format!(
            "File version changed since it was read (current v={})",
            short_hash(&actual)
        )));
    }
    Ok(())
}

impl Change {
    fn receipt(
        &self,
        preview: bool,
        precomputed: Option<&(Option<String>, Option<String>)>,
    ) -> Result<FileReceipt> {
        let (diff, diff_truncated, added_lines, removed_lines) = if preview {
            let before = text(self.before.as_deref().unwrap_or_default())?;
            let after = text(self.after.as_deref().unwrap_or_default())?;
            let diff = similar::TextDiff::configure()
                .timeout(Duration::from_millis(100))
                .diff_lines(before, after);
            let added_lines = diff
                .iter_all_changes()
                .filter(|c| c.tag() == similar::ChangeTag::Insert)
                .count();
            let removed_lines = diff
                .iter_all_changes()
                .filter(|c| c.tag() == similar::ChangeTag::Delete)
                .count();
            // Budget the formatter itself, rather than allocating an arbitrarily large diff.
            struct Bounded {
                value: String,
                truncated: bool,
            }
            impl std::fmt::Write for Bounded {
                fn write_str(&mut self, s: &str) -> std::fmt::Result {
                    let mut end = s.len().min(12000usize.saturating_sub(self.value.len()));
                    while !s.is_char_boundary(end) {
                        end -= 1;
                    }
                    self.value.push_str(&s[..end]);
                    if end < s.len() {
                        self.truncated = true;
                        return Err(std::fmt::Error);
                    }
                    Ok(())
                }
            }
            let mut shown = Bounded {
                value: String::new(),
                truncated: false,
            };
            let _ = std::fmt::write(
                &mut shown,
                format_args!("{}", diff.unified_diff().context_radius(2)),
            );
            (shown.value, shown.truncated, added_lines, removed_lines)
        } else {
            // Real commits record outcomes; the bounded diff belongs to previews only.
            (String::new(), false, 0, 0)
        };
        let (before_sha256, sha256) = match precomputed {
            Some((b, a)) => (b.clone(), a.clone()),
            None => (
                self.before.as_deref().map(hash),
                self.after.as_deref().map(hash),
            ),
        };
        Ok(FileReceipt {
            path: crate::policy::clean_path(&self.path),
            before_sha256,
            sha256,
            outcome: Outcome::Planned,
            error: None,
            diff,
            diff_truncated,
            added_lines,
            removed_lines,
        })
    }
}

#[cfg(unix)]
const O_NOFOLLOW: i32 = {
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(target_arch = "aarch64", target_arch = "arm")
    ))]
    {
        0x10000
    }
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        not(any(target_arch = "aarch64", target_arch = "arm"))
    ))]
    {
        0x20000
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        0x0100
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        0
    }
};

#[cfg(unix)]
fn is_eloop(e: &std::io::Error) -> bool {
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        e.raw_os_error() == Some(40)
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        e.raw_os_error() == Some(62)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        let _ = e;
        false
    }
}

#[cfg(not(windows))]
fn lock_exclusive(file: &File, path: &Path) -> Result<()> {
    fs2::FileExt::try_lock_exclusive(file).map_err(|e| {
        if e.kind() == std::io::ErrorKind::WouldBlock {
            Failure::conflict(format!(
                "File is locked by another concurrent commit: {}",
                path.display()
            ))
        } else {
            e.into()
        }
    })
}

#[cfg(not(windows))]
fn sync_parent_dir(path: &Path) -> Result<()> {
    if let Some(parent) = path.parent() {
        File::open(parent)?.sync_all()?;
    }
    Ok(())
}

#[cfg(unix)]
fn is_hard_link_unsupported(e: &std::io::Error) -> bool {
    if e.kind() == std::io::ErrorKind::Unsupported {
        return true;
    }
    let Some(code) = e.raw_os_error() else {
        return false;
    };
    // EPERM (1), EXDEV (18), EMLINK (31) are identical across Linux/macOS/BSDs.
    if matches!(code, 1 | 18 | 31) {
        return true;
    }
    #[cfg(any(target_os = "linux", target_os = "android"))]
    {
        code == 95
    }
    #[cfg(any(
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    ))]
    {
        matches!(code, 45 | 102)
    }
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios",
        target_os = "freebsd",
        target_os = "openbsd",
        target_os = "netbsd",
        target_os = "dragonfly"
    )))]
    {
        false
    }
}

struct Locked {
    file: File,
    path: PathBuf,
    created: bool,
    #[cfg(not(windows))]
    deleted: bool,
    #[cfg(not(windows))]
    orig_mode: Option<u32>,
}
impl Locked {
    fn open(change: &Change) -> Result<Self> {
        if change.before.is_none() {
            fs::create_dir_all(
                change
                    .path
                    .parent()
                    .ok_or_else(|| Failure::invalid("Missing parent"))?,
            )?;
        }
        let mut opts = OpenOptions::new();
        opts.read(true).write(true);
        if change.before.is_none() {
            opts.create_new(true);
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            use windows_sys::Win32::Storage::FileSystem::FILE_FLAG_OPEN_REPARSE_POINT;
            // DELETE access lets deletion be marked through this same exclusive handle;
            // FILE_FLAG_OPEN_REPARSE_POINT opens the link itself so the handle check below
            // detects symlinks/reparse points without following them.
            opts.share_mode(0)
                .access_mode(0x80000000 | 0x40000000 | 0x00010000)
                .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT);
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            if O_NOFOLLOW != 0 {
                opts.custom_flags(O_NOFOLLOW);
            }
        }
        // Declare before `file` so on error `file` drops (releasing OS locks) before removal.
        let mut create_guard: Option<TempPathGuard> = None;
        let mut file = opts.open(&change.path).map_err(|e| {
            #[cfg(unix)]
            if is_eloop(&e)
                || fs::symlink_metadata(&change.path).is_ok_and(|m| m.file_type().is_symlink())
            {
                return Failure::new(
                    Code::PermissionDenied,
                    "Mutation target is a symbolic link",
                    "Use its explicit workspace target path; link deletion/replacement requires an explicit filesystem command.",
                );
            }
            if exclusive(&e) || e.kind() == std::io::ErrorKind::AlreadyExists {
                Failure::conflict(format!(
                    "File is locked or appeared during validation: {}",
                    change.path.display()
                ))
            } else {
                e.into()
            }
        })?;
        if change.before.is_none() {
            create_guard = Some(TempPathGuard::new(change.path.clone()));
        }
        #[cfg(windows)]
        {
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT,
                GetFileInformationByHandle,
            };
            let mut info: BY_HANDLE_FILE_INFORMATION = unsafe { std::mem::zeroed() };
            if unsafe { GetFileInformationByHandle(file.as_raw_handle() as _, &mut info) } == 0 {
                return Err(std::io::Error::last_os_error().into());
            }
            if (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                return Err(Failure::new(
                    Code::PermissionDenied,
                    "Mutation target is a symbolic link or reparse point",
                    "Use its explicit workspace target path; link deletion/replacement requires an explicit filesystem command.",
                ));
            }
        }
        #[cfg(not(windows))]
        lock_exclusive(&file, &change.path)?;
        #[cfg(not(windows))]
        let orig_mode = if change.before.is_some() {
            use std::os::unix::fs::PermissionsExt;
            Some(file.metadata()?.permissions().mode())
        } else {
            None
        };
        let cap = change.before.as_ref().map_or(0, Vec::len).min(MAX_FILE + 1);
        let mut current = Vec::with_capacity(cap);
        (&mut file)
            .take(MAX_FILE as u64 + 1)
            .read_to_end(&mut current)?;
        if change.before.as_ref().is_some_and(|b| *b != current) {
            return Err(Failure::conflict(format!(
                "File changed during preparation: {}",
                change.path.display()
            )));
        }
        if let Some(g) = create_guard.as_mut() {
            g.disarm();
        }
        Ok(Self {
            file,
            path: change.path.clone(),
            created: change.before.is_none(),
            #[cfg(not(windows))]
            deleted: false,
            #[cfg(not(windows))]
            orig_mode,
        })
    }
    fn store(&mut self, bytes: &[u8], strict: bool) -> Result<()> {
        self.file.seek(SeekFrom::Start(0))?;
        self.file.write_all(bytes)?;
        self.file.set_len(bytes.len() as u64)?;
        if strict {
            self.file.sync_all()?;
        }
        Ok(())
    }
    fn delete(&mut self, strict: bool) -> Result<()> {
        #[cfg(windows)]
        {
            let _ = strict;
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
            };
            let info = FILE_DISPOSITION_INFO { DeleteFile: true };
            if unsafe {
                SetFileInformationByHandle(
                    self.file.as_raw_handle() as _,
                    FileDispositionInfo,
                    &info as *const _ as _,
                    std::mem::size_of_val(&info) as _,
                )
            } == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        #[cfg(not(windows))]
        {
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                let link_meta = fs::symlink_metadata(&self.path).map_err(|e| {
                    if e.kind() == std::io::ErrorKind::NotFound {
                        Failure::conflict(format!(
                            "File was already removed before delete: {}",
                            self.path.display()
                        ))
                    } else {
                        e.into()
                    }
                })?;
                let file_meta = self.file.metadata()?;
                if link_meta.file_type().is_symlink()
                    || link_meta.dev() != file_meta.dev()
                    || link_meta.ino() != file_meta.ino()
                {
                    return Err(Failure::conflict(format!(
                        "File was replaced before delete: {}",
                        self.path.display()
                    )));
                }
            }
            fs::remove_file(&self.path)?;
            self.deleted = true;
            if strict {
                sync_parent_dir(&self.path)?;
            }
        }
        Ok(())
    }
    fn undelete(&mut self, strict: bool) -> Result<()> {
        #[cfg(windows)]
        {
            let _ = strict;
            use std::os::windows::io::AsRawHandle;
            use windows_sys::Win32::Storage::FileSystem::{
                FILE_DISPOSITION_INFO, FileDispositionInfo, SetFileInformationByHandle,
            };
            let info = FILE_DISPOSITION_INFO { DeleteFile: false };
            if unsafe {
                SetFileInformationByHandle(
                    self.file.as_raw_handle() as _,
                    FileDispositionInfo,
                    &info as *const _ as _,
                    std::mem::size_of_val(&info) as _,
                )
            } == 0
            {
                return Err(std::io::Error::last_os_error().into());
            }
        }
        #[cfg(not(windows))]
        {
            if !self.deleted {
                return Ok(());
            }
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut opts = OpenOptions::new();
            opts.read(true).write(true).create_new(true);
            if O_NOFOLLOW != 0 {
                opts.custom_flags(O_NOFOLLOW);
            }
            if let Some(mode) = self.orig_mode {
                opts.mode(mode);
            }
            let file = opts.open(&self.path)?;
            let mut guard = TempPathGuard::new(self.path.clone());
            if let Some(mode) = self.orig_mode {
                file.set_permissions(fs::Permissions::from_mode(mode))?;
            }
            lock_exclusive(&file, &self.path)?;
            guard.disarm();
            self.file = file;
            self.deleted = false;
            if strict {
                sync_parent_dir(&self.path)?;
            }
        }
        Ok(())
    }
}
impl Drop for Locked {
    fn drop(&mut self) {
        let _ = &self.path;
    }
}

/// Replace an existing target file crash-atomically from a sibling temp file.
/// On Windows, `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` performs an atomic NTFS rename (~0.36 ms vs
/// ~4.64 ms for `ReplaceFileW`).
#[cfg(windows)]
pub(crate) fn atomic_replace_existing(
    target: &Path,
    replacement: &Path,
    strict: bool,
) -> std::io::Result<()> {
    use std::os::windows::ffi::OsStrExt;
    use windows_sys::Win32::Storage::FileSystem::{
        MOVEFILE_REPLACE_EXISTING, MOVEFILE_WRITE_THROUGH, MoveFileExW,
    };
    let mut dst: Vec<u16> = target.as_os_str().encode_wide().collect();
    dst.push(0);
    let mut src: Vec<u16> = replacement.as_os_str().encode_wide().collect();
    src.push(0);
    let flags = if strict {
        MOVEFILE_REPLACE_EXISTING | MOVEFILE_WRITE_THROUGH
    } else {
        MOVEFILE_REPLACE_EXISTING
    };
    let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), flags) };
    if ok == 0 {
        Err(std::io::Error::last_os_error())
    } else {
        Ok(())
    }
}

fn try_atomic_single_update(
    change: &Change,
    after: &[u8],
    locked: &mut Option<Locked>,
    strict: bool,
    mutated: &mut bool,
) -> Result<bool> {
    let parent = change
        .path
        .parent()
        .ok_or_else(|| Failure::invalid("Missing parent"))?;
    let (temp_path, mut temp_file) = create_temp_file(parent)?;
    let mut guard = TempPathGuard::new(temp_path.clone());
    #[cfg(not(windows))]
    if let Some(l) = locked.as_ref() {
        let perms = l.file.metadata()?.permissions();
        temp_file.set_permissions(perms)?;
    }
    temp_file.write_all(after)?;
    if strict {
        temp_file.sync_all()?;
    }
    drop(temp_file);
    #[cfg(windows)]
    {
        // Release exclusive target handle so NTFS atomic rename can swap.
        drop(locked.take());
        match atomic_replace_existing(&change.path, &temp_path, strict) {
            Ok(()) => {
                *mutated = true;
                guard.disarm();
                Ok(true)
            }
            Err(_) => {
                // Clean up sibling temp and fall back to verified in-place exclusive store.
                drop(guard);
                let reopened = Locked::open(change)?;
                *locked = Some(reopened);
                *mutated = true;
                locked.as_mut().expect("reopened").store(after, strict)?;
                Ok(false)
            }
        }
    }
    #[cfg(not(windows))]
    {
        #[cfg(unix)]
        if let Some(l) = locked.as_ref() {
            use std::os::unix::fs::MetadataExt;
            let link_meta = fs::symlink_metadata(&change.path).map_err(|e| {
                if e.kind() == std::io::ErrorKind::NotFound {
                    Failure::conflict(format!(
                        "File was removed before commit: {}",
                        change.path.display()
                    ))
                } else {
                    e.into()
                }
            })?;
            let file_meta = l.file.metadata()?;
            if link_meta.file_type().is_symlink()
                || link_meta.dev() != file_meta.dev()
                || link_meta.ino() != file_meta.ino()
            {
                return Err(Failure::conflict(format!(
                    "File was replaced before commit: {}",
                    change.path.display()
                )));
            }
        }
        fs::rename(&temp_path, &change.path)?;
        *mutated = true;
        guard.disarm();
        // Immediately release the flock on the unlinked old inode BEFORE parent.sync_all()
        // and BEFORE Point::AfterApply so any rollback reopens the new target inode.
        drop(locked.take());
        if strict {
            File::open(parent)?.sync_all()?;
        }
        Ok(true)
    }
}

#[cfg(unix)]
fn try_atomic_single_create(
    change: &Change,
    after: &[u8],
    locked: &mut Option<Locked>,
    strict: bool,
    mutated: &mut bool,
) -> Result<bool> {
    let parent = change
        .path
        .parent()
        .ok_or_else(|| Failure::invalid("Missing parent"))?;
    fs::create_dir_all(parent)?;
    if let Ok(m) = fs::symlink_metadata(&change.path) {
        if m.file_type().is_symlink() {
            return Err(Failure::new(
                Code::PermissionDenied,
                "Mutation target is a symbolic link",
                "Use its explicit workspace target path; link deletion/replacement requires an explicit filesystem command.",
            ));
        }
        return Err(Failure::conflict(format!(
            "File already exists: {}",
            change.path.display()
        )));
    }
    let (temp_path, mut temp_file) = create_temp_file(parent)?;
    let mut guard = TempPathGuard::new(temp_path.clone());
    temp_file.write_all(after)?;
    if strict {
        temp_file.sync_all()?;
    }
    drop(temp_file);
    match fs::hard_link(&temp_path, &change.path) {
        Ok(()) => {
            *mutated = true;
            let _ = fs::remove_file(&temp_path);
            guard.disarm();
            if strict {
                sync_parent_dir(&change.path)?;
            }
            Ok(true)
        }
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Err(Failure::conflict(format!(
            "File already exists: {}",
            change.path.display()
        ))),
        Err(e) if is_hard_link_unsupported(&e) => {
            drop(guard);
            let reopened = Locked::open(change)?;
            *locked = Some(reopened);
            *mutated = true;
            locked.as_mut().expect("reopened").store(after, strict)?;
            if strict {
                sync_parent_dir(&change.path)?;
            }
            Ok(false)
        }
        Err(e) => Err(e.into()),
    }
}

pub fn execute(changes: &[Change], preview: bool) -> Result<Receipt> {
    execute_inner(changes, preview, None, Durability::Balanced, false, |_| {
        Ok(())
    })
}
pub(crate) fn execute_prepared(
    changes: &[Change],
    hashes: &[(Option<String>, Option<String>)],
    durability: Durability,
) -> Result<Receipt> {
    execute_inner(changes, false, Some(hashes), durability, true, |_| Ok(()))
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Point {
    Apply(usize),
    AfterApply(usize),
    Rollback(usize),
}
#[cfg(test)]
pub(crate) fn execute_with(
    changes: &[Change],
    preview: bool,
    before_write: impl FnMut(Point) -> Result<()>,
) -> Result<Receipt> {
    execute_inner(
        changes,
        preview,
        None,
        Durability::Balanced,
        false,
        before_write,
    )
}
fn execute_inner(
    changes: &[Change],
    preview: bool,
    precomputed_hashes: Option<&[(Option<String>, Option<String>)]>,
    durability: Durability,
    already_validated: bool,
    mut before_write: impl FnMut(Point) -> Result<()>,
) -> Result<Receipt> {
    if !already_validated {
        validate(changes)?;
    }
    let strict = durability.is_strict();
    let mut receipt = Receipt {
        preview,
        success: true,
        crash_atomic: false,
        files: changes
            .iter()
            .enumerate()
            .map(|(i, c)| c.receipt(preview, precomputed_hashes.and_then(|h| h.get(i))))
            .collect::<Result<_>>()?,
        error: None,
        cwd: None,
    };
    let mut diff_budget = 32000usize;
    for file in &mut receipt.files {
        if file.diff.len() > diff_budget {
            let mut end = diff_budget;
            while !file.diff.is_char_boundary(end) {
                end -= 1;
            }
            file.diff.truncate(end);
            file.diff_truncated = true;
        }
        diff_budget = diff_budget.saturating_sub(file.diff.len());
    }
    if preview {
        return Ok(receipt);
    }
    for r in &mut receipt.files {
        r.outcome = Outcome::NotAttempted;
    }
    // Fast crash-atomic path for single-file updates (Write replace/append, Edit).
    if changes.len() == 1
        && let (Some(before), Some(after)) = (&changes[0].before, &changes[0].after)
    {
        let mut handle = match Locked::open(&changes[0]) {
            Ok(f) => Some(f),
            Err(e) => {
                receipt.success = false;
                receipt.error = Some(e.clone());
                receipt.files[0].error = Some(e);
                receipt.files[0].outcome = Outcome::Failed;
                return Ok(receipt);
            }
        };
        let mut mutated = false;
        let step = before_write(Point::Apply(0))
            .and_then(|()| {
                try_atomic_single_update(&changes[0], after, &mut handle, strict, &mut mutated)
            })
            .and_then(|atomic| {
                receipt.crash_atomic = atomic;
                before_write(Point::AfterApply(0))
            });
        match step {
            Ok(()) => {
                receipt.files[0].outcome = Outcome::Applied;
                return Ok(receipt);
            }
            Err(e) => {
                receipt.success = false;
                receipt.error = Some(e.clone());
                receipt.files[0].error = Some(e);
                if mutated {
                    let rb = before_write(Point::Rollback(0)).and_then(|()| {
                        if let Some(h) = handle.as_mut() {
                            h.store(before, strict)
                        } else {
                            let revert = Change {
                                path: changes[0].path.clone(),
                                before: Some(after.clone()),
                                after: Some(before.clone()),
                            };
                            let mut h = Some(Locked::open(&revert)?);
                            let mut _m = false;
                            try_atomic_single_update(&revert, before, &mut h, strict, &mut _m)
                                .map(|_| ())
                        }
                    });
                    receipt.files[0].outcome = match rb {
                        Ok(()) => Outcome::RolledBack,
                        Err(re) => {
                            receipt.files[0].error = Some(re);
                            Outcome::RollbackFailed
                        }
                    };
                } else {
                    receipt.files[0].outcome = Outcome::Failed;
                }
                return Ok(receipt);
            }
        }
    }
    // Crash-atomic single-file create on Unix via sibling temp + hard_link (never rename).
    #[cfg(unix)]
    if changes.len() == 1
        && changes[0].before.is_none()
        && let Some(after) = &changes[0].after
    {
        let mut handle: Option<Locked> = None;
        let mut mutated = false;
        let step = before_write(Point::Apply(0))
            .and_then(|()| {
                try_atomic_single_create(&changes[0], after, &mut handle, strict, &mut mutated)
            })
            .and_then(|atomic| {
                receipt.crash_atomic = atomic;
                before_write(Point::AfterApply(0))
            });
        match step {
            Ok(()) => {
                receipt.files[0].outcome = Outcome::Applied;
                return Ok(receipt);
            }
            Err(e) => {
                receipt.success = false;
                receipt.error = Some(e.clone());
                receipt.files[0].error = Some(e);
                if mutated {
                    let rb = before_write(Point::Rollback(0)).and_then(|()| {
                        if let Some(h) = handle.as_mut() {
                            let _ = h.file.set_len(0);
                            h.delete(strict)
                        } else {
                            let revert = Change {
                                path: changes[0].path.clone(),
                                before: Some(after.clone()),
                                after: None,
                            };
                            let mut h = Locked::open(&revert)?;
                            let _ = h.file.set_len(0);
                            h.delete(strict)
                        }
                    });
                    receipt.files[0].outcome = match rb {
                        Ok(()) => Outcome::RolledBack,
                        Err(re) => {
                            receipt.files[0].error = Some(re);
                            Outcome::RollbackFailed
                        }
                    };
                } else {
                    receipt.files[0].outcome = Outcome::Failed;
                }
                return Ok(receipt);
            }
        }
    }
    let mut locked: Vec<Locked> = Vec::with_capacity(changes.len());
    for (i, c) in changes.iter().enumerate() {
        match Locked::open(c) {
            Ok(f) => locked.push(f),
            Err(e) => {
                receipt.success = false;
                receipt.error = Some(e.clone());
                receipt.files[i].error = Some(e);
                receipt.files[i].outcome = Outcome::Failed;
                for (j, f) in locked.iter_mut().enumerate().filter(|(_, f)| f.created) {
                    let _ = f.file.set_len(0);
                    if let Err(e) = f.delete(strict) {
                        receipt.files[j].outcome = Outcome::RollbackFailed;
                        receipt.files[j].error = Some(e);
                    }
                }
                return Ok(receipt);
            }
        }
    }
    // Execute creates/modifies BEFORE deletes while preserving `receipt.files[i]` indexing.
    let mut order: Vec<usize> = (0..changes.len()).collect();
    order.sort_by_key(|&i| changes[i].after.is_none());

    for (step_idx, &i) in order.iter().enumerate() {
        let c = &changes[i];
        let result = before_write(Point::Apply(i))
            .and_then(|()| match &c.after {
                Some(b) => {
                    locked[i].store(b, strict)?;
                    #[cfg(not(windows))]
                    if locked[i].created && strict {
                        sync_parent_dir(&c.path)?;
                    }
                    Ok(())
                }
                None => locked[i].delete(strict),
            })
            .and_then(|()| before_write(Point::AfterApply(i)));
        if let Err(e) = result {
            receipt.success = false;
            receipt.error = Some(e.clone());
            receipt.files[i].error = Some(e);
            let attempted = &order[..=step_idx];
            // Phase 1: free space by truncating and deleting newly created files first.
            for &j in attempted.iter().rev() {
                if changes[j].before.is_none() {
                    let result = before_write(Point::Rollback(j)).and_then(|()| {
                        let _ = locked[j].file.set_len(0);
                        locked[j].delete(strict)
                    });
                    receipt.files[j].outcome = match result {
                        Ok(()) => Outcome::RolledBack,
                        Err(e) => {
                            receipt.files[j].error = Some(e);
                            Outcome::RollbackFailed
                        }
                    };
                }
            }
            // Reservations for not-yet-attempted new files also need removal.
            for &j in &order[step_idx + 1..] {
                if locked[j].created {
                    let _ = locked[j].file.set_len(0);
                    if let Err(e) = locked[j].delete(strict) {
                        receipt.files[j].outcome = Outcome::RollbackFailed;
                        receipt.files[j].error = Some(e);
                    }
                }
            }
            // Phase 2: restore modified and deleted existing files.
            for &j in attempted.iter().rev() {
                if let Some(b) = &changes[j].before {
                    let result = before_write(Point::Rollback(j)).and_then(|()| {
                        if changes[j].after.is_none() {
                            #[cfg(windows)]
                            {
                                locked[j].undelete(strict)
                            }
                            #[cfg(not(windows))]
                            {
                                if locked[j].deleted {
                                    locked[j]
                                        .undelete(strict)
                                        .and_then(|()| locked[j].store(b, strict))
                                } else {
                                    Ok(())
                                }
                            }
                        } else {
                            locked[j].store(b, strict)
                        }
                    });
                    receipt.files[j].outcome = match result {
                        Ok(()) => Outcome::RolledBack,
                        Err(e) => {
                            receipt.files[j].error = Some(e);
                            Outcome::RollbackFailed
                        }
                    };
                }
            }
            return Ok(receipt);
        }
        receipt.files[i].outcome = Outcome::Applied;
    }
    Ok(receipt)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn conflict_and_injected_failure_preserve_external_and_restore_each_file() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let b = d.path().join("b");
        fs::write(&a, b"old").unwrap();
        let changes = vec![
            Change {
                path: a.clone(),
                before: Some(b"old".to_vec()),
                after: Some(b"new".to_vec()),
            },
            Change {
                path: b.clone(),
                before: None,
                after: Some(b"b".to_vec()),
            },
        ];
        assert!(execute(&changes, true).unwrap().preview);
        assert!(!b.exists());
        fs::write(&a, b"external").unwrap();
        assert!(!execute(&changes, false).unwrap().success);
        assert_eq!(fs::read(&a).unwrap(), b"external");
        assert!(!b.exists());
        fs::write(&a, b"old").unwrap();
        let report = execute_with(&changes, false, |i| {
            if i == Point::Apply(1) {
                Err(Failure::new(Code::Io, "injected disk failure", "inspect"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert!(!report.success);
        assert_eq!(report.files[0].outcome, Outcome::RolledBack);
        assert_eq!(report.files[1].outcome, Outcome::RolledBack);
        assert_eq!(fs::read(&a).unwrap(), b"old");
        assert!(!b.exists());
    }
    #[test]
    fn failed_rollback_is_reported_per_file_and_does_not_claim_restoration() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a");
        let b = d.path().join("b");
        fs::write(&a, b"old-a").unwrap();
        fs::write(&b, b"old-b").unwrap();
        let changes = vec![
            Change {
                path: a.clone(),
                before: Some(b"old-a".to_vec()),
                after: Some(b"new-a".to_vec()),
            },
            Change {
                path: b.clone(),
                before: Some(b"old-b".to_vec()),
                after: Some(b"new-b".to_vec()),
            },
        ];
        let r = execute_with(&changes, false, |point| {
            if matches!(point, Point::Apply(1) | Point::Rollback(0)) {
                Err(Failure::new(
                    Code::Io,
                    "injected storage failure",
                    "inspect recovery data",
                ))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert!(!r.success);
        assert_eq!(r.files[0].outcome, Outcome::RollbackFailed);
        assert_eq!(r.files[1].outcome, Outcome::RolledBack);
        assert_eq!(fs::read(&a).unwrap(), b"new-a");
        assert_eq!(fs::read(&b).unwrap(), b"old-b");
    }
    #[cfg(windows)]
    #[test]
    fn windows_commit_excludes_external_writes_and_rename_until_handles_close() {
        use std::sync::mpsc;
        let d = tempfile::tempdir().unwrap();
        let path = d.path().join("a");
        fs::write(&path, b"old").unwrap();
        let (ready_tx, ready_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let target = path.clone();
        let worker = std::thread::spawn(move || {
            execute_with(
                &[Change {
                    path: target,
                    before: Some(b"old".to_vec()),
                    after: Some(b"new".to_vec()),
                }],
                false,
                |point| {
                    if point == Point::Apply(0) {
                        ready_tx.send(()).unwrap();
                        release_rx.recv().unwrap();
                    }
                    Ok(())
                },
            )
        });
        ready_rx.recv_timeout(Duration::from_secs(3)).unwrap();
        let external = fs::OpenOptions::new().write(true).open(&path);
        let renamed = fs::rename(&path, d.path().join("renamed"));
        release_tx.send(()).unwrap();
        let r = worker.join().unwrap().unwrap();
        assert!(external.is_err());
        assert!(renamed.is_err());
        assert!(r.success);
        assert_eq!(fs::read(path).unwrap(), b"new");
    }
    #[test]
    fn multi_file_diff_output_has_a_global_budget() {
        let d = tempfile::tempdir().unwrap();
        let changes = (0..8)
            .map(|i| Change {
                path: d.path().join(i.to_string()),
                before: None,
                after: Some(("line\n".repeat(5000)).into_bytes()),
            })
            .collect::<Vec<_>>();
        let r = execute(&changes, true).unwrap();
        assert!(r.files.iter().map(|f| f.diff.len()).sum::<usize>() <= 32000);
        assert!(r.files.iter().any(|f| f.diff_truncated));
        assert!(fs::read_dir(d.path()).unwrap().next().is_none());
    }
    #[test]
    fn validate_rejects_duplicate_normalized_target_paths() {
        let d = tempfile::tempdir().unwrap();
        let sub = d.path().join("sub");
        fs::create_dir(&sub).unwrap();
        let a = d.path().join("target.txt");
        let a_alias = sub.join("..").join("target.txt");
        let changes = vec![
            Change {
                path: a,
                before: None,
                after: Some(b"one".to_vec()),
            },
            Change {
                path: a_alias,
                before: None,
                after: Some(b"two".to_vec()),
            },
        ];
        let err = validate(&changes).unwrap_err();
        assert_eq!(err.code, Code::InvalidArguments);
    }
    #[test]
    fn single_file_after_apply_failure_rolls_back_content() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("single.txt");
        fs::write(&a, b"original").unwrap();
        let changes = vec![Change {
            path: a.clone(),
            before: Some(b"original".to_vec()),
            after: Some(b"updated".to_vec()),
        }];
        let r = execute_with(&changes, false, |point| {
            if point == Point::AfterApply(0) {
                Err(Failure::new(Code::Io, "injected after-apply", "inspect"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert!(!r.success);
        assert_eq!(r.files[0].outcome, Outcome::RolledBack);
        assert_eq!(fs::read(&a).unwrap(), b"original");
    }
    #[test]
    fn creates_and_modifies_run_before_deletes_preserving_receipt_order() {
        let d = tempfile::tempdir().unwrap();
        let del = d.path().join("del.txt");
        let create = d.path().join("create.txt");
        fs::write(&del, b"keep-me").unwrap();
        let changes = vec![
            Change {
                path: del.clone(),
                before: Some(b"keep-me".to_vec()),
                after: None,
            },
            Change {
                path: create.clone(),
                before: None,
                after: Some(b"new-file".to_vec()),
            },
        ];
        let mut applied_order = Vec::new();
        let r = execute_with(&changes, false, |point| {
            if let Point::Apply(idx) = point {
                applied_order.push(idx);
                if idx == 1 {
                    return Err(Failure::new(Code::Io, "fail create", "inspect"));
                }
            }
            Ok(())
        })
        .unwrap();
        assert_eq!(applied_order, vec![1]);
        assert!(!r.success);
        assert_eq!(r.files[0].outcome, Outcome::NotAttempted);
        assert_eq!(r.files[1].outcome, Outcome::RolledBack);
        assert_eq!(fs::read(&del).unwrap(), b"keep-me");
        assert!(!create.exists());
    }
    #[cfg(unix)]
    #[test]
    fn unix_undelete_fails_rollback_when_path_externally_occupied_and_restores_mode() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a.txt");
        let b = d.path().join("b.txt");
        fs::write(&a, b"old-a").unwrap();
        fs::write(&b, b"old-b").unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).unwrap();
        let changes = vec![
            Change {
                path: a.clone(),
                before: Some(b"old-a".to_vec()),
                after: None,
            },
            Change {
                path: b.clone(),
                before: Some(b"old-b".to_vec()),
                after: None,
            },
        ];
        let a_for_hook = a.clone();
        let r = execute_with(&changes, false, move |point| {
            if point == Point::Apply(1) {
                // Occupy the just-deleted path `a` externally before rollback runs.
                fs::write(&a_for_hook, b"external-occupant").unwrap();
                return Err(Failure::new(Code::Io, "fail second delete", "inspect"));
            }
            Ok(())
        })
        .unwrap();
        assert!(!r.success);
        assert_eq!(r.files[0].outcome, Outcome::RollbackFailed);
        assert_eq!(fs::read(&a).unwrap(), b"external-occupant");

        // When not externally occupied, undelete restores both content and original mode.
        fs::write(&a, b"old-a").unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o600)).unwrap();
        let r2 = execute_with(&changes, false, |point| {
            if point == Point::Apply(1) {
                Err(Failure::new(Code::Io, "fail second delete", "inspect"))
            } else {
                Ok(())
            }
        })
        .unwrap();
        assert!(!r2.success);
        assert_eq!(r2.files[0].outcome, Outcome::RolledBack);
        assert_eq!(fs::read(&a).unwrap(), b"old-a");
        assert_eq!(
            fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }
    #[cfg(unix)]
    #[test]
    fn unix_single_file_atomic_update_preserves_permissions() {
        use std::os::unix::fs::PermissionsExt;
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("script.sh");
        fs::write(&a, b"#!/bin/sh\necho old\n").unwrap();
        fs::set_permissions(&a, fs::Permissions::from_mode(0o750)).unwrap();
        let changes = vec![Change {
            path: a.clone(),
            before: Some(b"#!/bin/sh\necho old\n".to_vec()),
            after: Some(b"#!/bin/sh\necho new\n".to_vec()),
        }];
        let r = execute(&changes, false).unwrap();
        assert!(r.success);
        assert!(r.crash_atomic);
        assert_eq!(
            fs::metadata(&a).unwrap().permissions().mode() & 0o777,
            0o750
        );
    }
    #[cfg(unix)]
    #[test]
    fn unix_single_file_create_is_crash_atomic_and_conflicts_if_existing() {
        let d = tempfile::tempdir().unwrap();
        let target = d.path().join("created.txt");
        let changes = vec![Change {
            path: target.clone(),
            before: None,
            after: Some(b"hello world".to_vec()),
        }];
        let r =
            execute_inner(&changes, false, None, Durability::Strict, false, |_| Ok(())).unwrap();
        assert!(r.success);
        assert!(r.crash_atomic);
        assert_eq!(fs::read(&target).unwrap(), b"hello world");
        // No leftover temp files.
        let names: Vec<String> = fs::read_dir(d.path())
            .unwrap()
            .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        assert_eq!(names, vec!["created.txt".to_string()]);

        // Attempting to create the already-existing file must return Conflict without overwriting.
        let r2 = execute(&changes, false).unwrap();
        assert!(!r2.success);
        assert_eq!(r2.error.as_ref().unwrap().code, Code::Conflict);
        assert_eq!(fs::read(&target).unwrap(), b"hello world");
    }
    #[cfg(unix)]
    #[test]
    fn unix_flock_would_block_maps_to_conflict() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("locked.txt");
        fs::write(&a, b"old").unwrap();
        let held = OpenOptions::new().read(true).write(true).open(&a).unwrap();
        fs2::FileExt::try_lock_exclusive(&held).unwrap();
        let changes = vec![Change {
            path: a.clone(),
            before: Some(b"old".to_vec()),
            after: Some(b"new".to_vec()),
        }];
        let r = execute(&changes, false).unwrap();
        assert!(!r.success);
        assert_eq!(r.error.as_ref().unwrap().code, Code::Conflict);
        drop(held);
        assert_eq!(fs::read(&a).unwrap(), b"old");
    }
    #[cfg(unix)]
    #[test]
    fn unix_delete_rejects_replaced_inode_with_conflict() {
        let d = tempfile::tempdir().unwrap();
        let a = d.path().join("a.txt");
        let b = d.path().join("b.txt");
        fs::write(&a, b"old-a").unwrap();
        fs::write(&b, b"old-b").unwrap();
        let changes = vec![
            Change {
                path: a.clone(),
                before: Some(b"old-a".to_vec()),
                after: Some(b"new-a".to_vec()),
            },
            Change {
                path: b.clone(),
                before: Some(b"old-b".to_vec()),
                after: None,
            },
        ];
        let b_clone = b.clone();
        let tmp = d.path().join("replacement.txt");
        let r = execute_with(&changes, false, move |point| {
            if point == Point::Apply(1) {
                fs::write(&tmp, b"brand-new-inode").unwrap();
                fs::rename(&tmp, &b_clone).unwrap();
            }
            Ok(())
        })
        .unwrap();
        assert!(!r.success);
        assert_eq!(r.files[1].error.as_ref().unwrap().code, Code::Conflict);
        // The externally replaced inode at b must NOT have been deleted.
        assert_eq!(fs::read(&b).unwrap(), b"brand-new-inode");
        // And file a was rolled back cleanly.
        assert_eq!(fs::read(&a).unwrap(), b"old-a");
    }
}
