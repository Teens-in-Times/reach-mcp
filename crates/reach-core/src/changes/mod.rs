//! File plans and commits share one version check and one truthful receipt model.
//! Windows holds non-sharing handles through commit and rollback. Existing files
//! are updated through those handles; this is NOT crash-atomic replacement.
mod execute;
mod io;
mod locked;

#[cfg(test)]
pub(crate) use execute::Point;
pub use execute::execute;
#[cfg(all(test, unix))]
use execute::execute_inner;
pub(crate) use execute::execute_prepared;
#[cfg(test)]
pub(crate) use execute::execute_with;
#[cfg(windows)]
pub(crate) use io::atomic_replace_existing;
pub use io::bytes;
use io::mutation_symlink_denied;
pub(crate) use io::{
    bytes_no_follow_leaf, create_temp_file, exclusive, exclusively_held, open_regular_read,
};

#[cfg(all(test, unix))]
use crate::types::Durability;
use crate::{
    error::{Code, Failure, Result},
    util::hash,
};
use serde::{Deserialize, Serialize};
#[cfg(all(test, unix))]
use std::fs::OpenOptions;
use std::{
    collections::HashSet,
    fs,
    path::{Component, Path, PathBuf},
    time::Duration,
};

pub const MAX_FILE: usize = 16 * 1024 * 1024;
pub struct Change {
    pub path: PathBuf,
    pub before: Option<Vec<u8>>,
    pub after: Option<Vec<u8>>,
    pub matched_by: Option<String>,
}

#[cfg_attr(not(windows), allow(dead_code))]
fn normalize_windows_target_key(raw: &str) -> String {
    let mut s = raw.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest
            .as_bytes()
            .get(..4)
            .is_some_and(|prefix| prefix.eq_ignore_ascii_case(b"UNC\\"))
        {
            s = format!(r"\\{}", &rest[4..]);
        } else {
            s = rest.to_owned();
        }
    }
    s.to_lowercase()
}

pub(crate) fn normalize_target_key(path: &Path) -> String {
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
        normalize_windows_target_key(&clean.to_string_lossy())
    } else if cfg!(target_os = "macos") {
        clean.to_string_lossy().to_lowercase()
    } else {
        clean.to_string_lossy().into_owned()
    }
}

#[cfg(windows)]
fn windows_file_id(path: &Path) -> Option<(u32, u32, u32)> {
    use std::os::windows::{fs::OpenOptionsExt, io::AsRawHandle};
    use windows_sys::Win32::{
        Foundation::HANDLE,
        Storage::FileSystem::{
            BY_HANDLE_FILE_INFORMATION, FILE_ATTRIBUTE_REPARSE_POINT, FILE_FLAG_OPEN_REPARSE_POINT,
            FILE_READ_ATTRIBUTES, FILE_SHARE_DELETE, FILE_SHARE_READ, FILE_SHARE_WRITE,
            GetFileInformationByHandle,
        },
    };
    let file = fs::OpenOptions::new()
        .access_mode(FILE_READ_ATTRIBUTES)
        .share_mode(FILE_SHARE_READ | FILE_SHARE_WRITE | FILE_SHARE_DELETE)
        .custom_flags(FILE_FLAG_OPEN_REPARSE_POINT)
        .open(path)
        .ok()?;
    let handle: HANDLE = file.as_raw_handle().cast();
    let mut info: BY_HANDLE_FILE_INFORMATION = unsafe {
        // SAFETY: `BY_HANDLE_FILE_INFORMATION` is a plain-old-data Win32 struct
        // (all integer/FILETIME fields) for which all-zeroes is a valid initial value.
        std::mem::zeroed()
    };
    let ok = unsafe {
        // SAFETY: `handle` is borrowed from the open `File` (valid for the duration of
        // this call), and `&mut info` is a valid, aligned, writable pointer to a
        // `BY_HANDLE_FILE_INFORMATION` struct.
        GetFileInformationByHandle(handle, &mut info)
    };
    if ok == 0
        || (info.dwFileAttributes & FILE_ATTRIBUTE_REPARSE_POINT) != 0
        || info.dwVolumeSerialNumber == 0
        || (info.nFileIndexHigh == 0 && info.nFileIndexLow == 0)
    {
        return None;
    }
    Some((
        info.dwVolumeSerialNumber,
        info.nFileIndexHigh,
        info.nFileIndexLow,
    ))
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
    #[cfg(unix)]
    let mut seen_inodes: HashSet<(u64, u64)> = HashSet::with_capacity(changes.len());
    #[cfg(windows)]
    let mut seen_file_ids: HashSet<(u32, u32, u32)> = HashSet::with_capacity(changes.len());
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
        if let Ok(meta) = fs::symlink_metadata(&c.path) {
            if crate::policy::is_symlink_or_reparse(&meta) {
                return Err(mutation_symlink_denied());
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if meta.file_type().is_file() && !seen_inodes.insert((meta.dev(), meta.ino())) {
                    return Err(Failure::invalid(format!(
                        "Duplicate target file (hard-link alias) in change set: {}",
                        c.path.display()
                    )));
                }
            }
            #[cfg(windows)]
            if meta.file_type().is_file()
                && let Some(file_id) = windows_file_id(&c.path)
                && !seen_file_ids.insert(file_id)
            {
                return Err(Failure::invalid(format!(
                    "Duplicate target file (hard-link alias) in change set: {}",
                    c.path.display()
                )));
            }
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
impl Outcome {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Planned => "planned",
            Self::Applied => "applied",
            Self::NotAttempted => "not_attempted",
            Self::Failed => "failed",
            Self::RolledBack => "rolled_back",
            Self::RollbackFailed => "rollback_failed",
        }
    }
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub matched_by: Option<String>,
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
    #[serde(default, skip_serializing_if = "is_false")]
    pub not_found: bool,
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

#[cfg(test)]
pub use crate::util::WIRE_HASH_LEN;
pub use crate::util::{SHORT_HASH_LEN, short_hash, wire_hash};
/// Verify optimistic-concurrency version guard. Accepts either a full 64-char SHA-256
/// or a short 8+ hex character prefix (32+ bits of entropy).
pub fn verify(expected: &str, bytes: &[u8]) -> Result<()> {
    let actual = hash(bytes);
    let expected = expected.trim();
    let matches = (SHORT_HASH_LEN..=64).contains(&expected.len())
        && expected.bytes().all(|b| b.is_ascii_hexdigit())
        && actual.starts_with(&expected.to_ascii_lowercase());
    if !matches {
        return Err(Failure::new(
            Code::Conflict,
            format!(
                "File version changed since it was read (current v={})",
                short_hash(&actual)
            ),
            "Read the current file to refresh the cached SHA-256 (then omit expected_sha256), or pass its current SHA-256 explicitly.",
        ));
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
            path: crate::util::clean_path(&self.path),
            before_sha256,
            sha256,
            outcome: Outcome::Planned,
            error: None,
            diff,
            diff_truncated,
            added_lines,
            removed_lines,
            matched_by: self.matched_by.clone(),
        })
    }
}

#[cfg(test)]
mod tests;
