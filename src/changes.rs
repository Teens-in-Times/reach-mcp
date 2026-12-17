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
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    path::{Path, PathBuf},
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};

static TMP_SEQ: AtomicU64 = AtomicU64::new(1);

pub(crate) fn fast_temp_path(dir: &Path) -> PathBuf {
    let seq = TMP_SEQ.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    dir.join(format!(".reach-tmp-{pid}-{seq}"))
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
    for c in changes {
        if !c.path.is_absolute() {
            return Err(Failure::invalid(
                "Change targets must be absolute local paths",
            ));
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
    pub proposed_sha256: Option<String>,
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
pub fn short_hash(full: &str) -> &str {
    &full[..full.len().min(12)]
}
/// Verify optimistic-concurrency version guard. Accepts either a full 64-char SHA-256
/// or a short 12+ hex character prefix (48+ bits of entropy).
pub fn verify(expected: &str, bytes: &[u8]) -> Result<()> {
    let actual = hash(bytes);
    let expected = expected.trim();
    let matches = (12..=64).contains(&expected.len())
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
        let (before_sha256, proposed_sha256) = match precomputed {
            Some((b, a)) => (b.clone(), a.clone()),
            None => (
                self.before.as_deref().map(hash),
                self.after.as_deref().map(hash),
            ),
        };
        Ok(FileReceipt {
            path: crate::policy::clean_path(&self.path),
            before_sha256,
            proposed_sha256,
            outcome: Outcome::Planned,
            error: None,
            diff,
            diff_truncated,
            added_lines,
            removed_lines,
        })
    }
}

struct Locked {
    file: File,
    path: PathBuf,
    created: bool,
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
            // DELETE access lets deletion be marked through this same exclusive handle.
            opts.share_mode(0)
                .access_mode(0x80000000 | 0x40000000 | 0x00010000);
        }
        let mut file = opts.open(&change.path).map_err(|e| {
            if exclusive(&e) || e.kind() == std::io::ErrorKind::AlreadyExists {
                Failure::conflict(format!(
                    "File is locked or appeared during validation: {}",
                    change.path.display()
                ))
            } else {
                e.into()
            }
        })?;
        #[cfg(not(windows))]
        fs2::FileExt::try_lock_exclusive(&file)?;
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
        Ok(Self {
            file,
            path: change.path.clone(),
            created: change.before.is_none(),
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
    fn delete(&mut self) -> Result<()> {
        #[cfg(windows)]
        {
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
        fs::remove_file(&self.path)?;
        Ok(())
    }
    fn undelete(&mut self) -> Result<()> {
        #[cfg(windows)]
        {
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
            if !self.path.exists() {
                self.file = OpenOptions::new()
                    .read(true)
                    .write(true)
                    .create_new(true)
                    .open(&self.path)?;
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
) -> Result<bool> {
    let parent = change
        .path
        .parent()
        .ok_or_else(|| Failure::invalid("Missing parent"))?;
    let temp_path = fast_temp_path(parent);
    let mut temp_file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temp_path)?;
    let mut guard = TempPathGuard::new(temp_path.clone());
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
                guard.disarm();
                Ok(true)
            }
            Err(_) => {
                // Clean up sibling temp and fall back to verified in-place exclusive store.
                drop(guard);
                let mut reopened = Locked::open(change)?;
                reopened.store(after, strict)?;
                *locked = Some(reopened);
                Ok(false)
            }
        }
    }
    #[cfg(not(windows))]
    {
        drop(locked.take());
        fs::rename(&temp_path, &change.path)?;
        guard.disarm();
        Ok(true)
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
        && let (Some(_before), Some(after)) = (&changes[0].before, &changes[0].after)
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
        let step = before_write(Point::Apply(0))
            .and_then(|()| try_atomic_single_update(&changes[0], after, &mut handle, strict))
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
                receipt.files[0].outcome = Outcome::Failed;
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
                    if let Err(e) = f.delete() {
                        receipt.files[j].outcome = Outcome::RollbackFailed;
                        receipt.files[j].error = Some(e);
                    }
                }
                return Ok(receipt);
            }
        }
    }
    for (i, c) in changes.iter().enumerate() {
        let result = before_write(Point::Apply(i))
            .and_then(|()| match &c.after {
                Some(b) => locked[i].store(b, strict),
                None => locked[i].delete(),
            })
            .and_then(|()| before_write(Point::AfterApply(i)));
        if let Err(e) = result {
            receipt.success = false;
            receipt.error = Some(e.clone());
            receipt.files[i].error = Some(e);
            // The failing write may already have changed bytes: roll it back too.
            for j in (0..=i).rev() {
                let result =
                    before_write(Point::Rollback(j)).and_then(|()| match &changes[j].before {
                        Some(b) => locked[j]
                            .undelete()
                            .and_then(|()| locked[j].store(b, strict)),
                        None => locked[j].delete(),
                    });
                receipt.files[j].outcome = match result {
                    Ok(()) => Outcome::RolledBack,
                    Err(e) => {
                        receipt.files[j].error = Some(e);
                        Outcome::RollbackFailed
                    }
                };
            }
            // Reservations for not-yet-attempted new files also need removal.
            for (j, file) in locked.iter_mut().enumerate().skip(i + 1) {
                if file.created
                    && let Err(e) = file.delete()
                {
                    receipt.files[j].outcome = Outcome::RollbackFailed;
                    receipt.files[j].error = Some(e);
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
}
