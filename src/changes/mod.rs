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
pub(crate) use io::{bytes_no_follow_leaf, create_temp_file, exclusive, exclusively_held};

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
                matched_by: None,
            },
            Change {
                path: b.clone(),
                before: None,
                after: Some(b"b".to_vec()),
                matched_by: None,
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
        assert_eq!(report.files[1].outcome, Outcome::Failed);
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
                matched_by: None,
            },
            Change {
                path: b.clone(),
                before: Some(b"old-b".to_vec()),
                after: Some(b"new-b".to_vec()),
                matched_by: None,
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
        assert_eq!(r.files[1].outcome, Outcome::Failed);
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
                    matched_by: None,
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
                matched_by: None,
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
                matched_by: None,
            },
            Change {
                path: a_alias,
                before: None,
                after: Some(b"two".to_vec()),
                matched_by: None,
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
            matched_by: None,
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
                matched_by: None,
            },
            Change {
                path: create.clone(),
                before: None,
                after: Some(b"new-file".to_vec()),
                matched_by: None,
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
        assert_eq!(r.files[1].outcome, Outcome::Failed);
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
                matched_by: None,
            },
            Change {
                path: b.clone(),
                before: Some(b"old-b".to_vec()),
                after: None,
                matched_by: None,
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
            matched_by: None,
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
            matched_by: None,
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
            matched_by: None,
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
                matched_by: None,
            },
            Change {
                path: b.clone(),
                before: Some(b"old-b".to_vec()),
                after: None,
                matched_by: None,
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

    #[test]
    fn normalize_windows_target_key_handles_non_ascii_verbatim_paths() {
        assert_eq!(normalize_windows_target_key(r"\\?\a中"), "a中");
        assert_eq!(normalize_windows_target_key(r"\\?\ab中"), "ab中");
        assert_eq!(normalize_windows_target_key(r"\\?\a😀"), "a😀");
        assert_eq!(normalize_windows_target_key(r"\\?\😀"), "😀");
        assert_eq!(normalize_windows_target_key(r"\\?\a"), "a");
        assert_eq!(
            normalize_windows_target_key(r"\\?\C:\Dir\a中.txt"),
            r"c:\dir\a中.txt"
        );
        assert_eq!(
            normalize_windows_target_key(r"\\?\UNC\Server\Share\a中.txt"),
            r"\\server\share\a中.txt"
        );
        assert_eq!(
            normalize_windows_target_key(r"\\?\unc\SERVER\share/sub/😀.png"),
            r"\\server\share\sub\😀.png"
        );
        // Exercise the Path entrypoint directly without panicking on any OS.
        let _ = normalize_target_key(Path::new(r"\\?\a中"));
        let _ = normalize_target_key(Path::new(r"\\?\ab中"));
    }
}
