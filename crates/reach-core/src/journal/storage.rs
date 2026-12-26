use crate::util::hash;
use crate::{
    changes::{self, Change, Receipt},
    error::{Code, Failure, Result},
    types::{Durability, Version},
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(super) const INLINE_BEFORE_FILE_LIMIT: usize = 256 * 1024;
const INLINE_BEFORE_TOTAL_LIMIT: usize = 512 * 1024;
pub(super) const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Entry {
    pub(super) path: PathBuf,
    pub(super) before: Version,
    pub(super) proposed: Version,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub(super) before_inline: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct FinishDelta {
    pub(super) finished: Receipt,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub(super) enum Phase {
    Prepared,
    Finished { receipt: Receipt },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(super) struct Manifest {
    pub(super) version: u8,
    pub(super) task_id: Uuid,
    pub(super) owner: String,
    pub(super) files: Vec<Entry>,
    #[serde(flatten)]
    pub(super) phase: Phase,
}

pub(super) fn flat_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(format!("{id}.json"))
}
pub(super) fn manifest_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(id.to_string()).join("manifest.json")
}
pub(super) fn reverted_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(format!("{id}.reverted"))
}
pub(crate) fn is_reverted(root: &Path, id: Uuid) -> bool {
    reverted_path(root, id).is_file()
}
pub(crate) fn mark_reverted(root: &Path, ids: &[Uuid]) {
    for &id in ids {
        let _ = fs::write(reverted_path(root, id), b"1");
    }
}
pub(crate) fn exists(root: &Path, id: Uuid) -> bool {
    flat_path(root, id).is_file() || manifest_path(root, id).is_file()
}
pub(crate) fn disk_usage_for(root: &Path, id: Uuid) -> Result<u64> {
    let flat = flat_path(root, id);
    match fs::metadata(&flat) {
        Ok(m) if m.is_file() => return Ok(m.len()),
        Ok(_) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e.into()),
    }
    disk_usage(&root.join(id.to_string()))
}
pub(super) fn encode_json_line(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect recovery storage."))?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(super) fn persist_manifest_dir(root: &Path, m: &Manifest, strict: bool) -> Result<u64> {
    let dir = root.join(m.task_id.to_string());
    let bytes = encode_json_line(m)?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Failure::new(
            Code::InvalidState,
            "Recovery manifest exceeds size limit",
            "Inspect the returned per-file receipt before repeating any action.",
        ));
    }
    let len = bytes.len() as u64;
    let (tmp, mut f) = changes::create_temp_file(&dir)?;
    let write_res = f
        .write_all(&bytes)
        .and_then(|()| if strict { f.sync_all() } else { Ok(()) });
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    let target = manifest_path(root, m.task_id);
    #[cfg(windows)]
    let move_res = changes::atomic_replace_existing(&target, &tmp, strict);
    #[cfg(not(windows))]
    let move_res = fs::rename(&tmp, &target);
    if let Err(e) = move_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    #[cfg(not(windows))]
    if strict {
        File::open(&dir)?.sync_all()?;
    }
    Ok(len)
}

pub(super) struct PreparedJournal {
    pub(super) manifest: Manifest,
    pub(super) hashes: Vec<(Option<String>, Option<String>)>,
    pub(super) handle: Option<File>,
    pub(super) disk_bytes: u64,
    pub(super) manifest_len: u64,
}

type HashPair = (Option<String>, Option<String>);

fn ensure_dir_on_not_found<T>(
    dir: &Path,
    mut op: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    match op() {
        Ok(val) => Ok(val),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::create_dir_all(dir)?;
            op()
        }
        Err(e) => Err(e),
    }
}

fn build_entry_with_hashes(
    change: &Change,
    pair: HashPair,
    inline_before: bool,
) -> Result<(Entry, HashPair)> {
    let before_inline = if inline_before {
        match change.before.as_deref() {
            Some(b) => Some(changes::text(b)?.to_owned()),
            None => None,
        }
    } else {
        None
    };
    let before = pair
        .0
        .as_ref()
        .map_or(Version::Absent, |s| Version::Present { sha256: s.clone() });
    let proposed = pair
        .1
        .as_ref()
        .map_or(Version::Absent, |s| Version::Present { sha256: s.clone() });
    Ok((
        Entry {
            path: change.path.clone(),
            before,
            proposed,
            before_inline,
        },
        pair,
    ))
}

fn build_entry_and_hashes(change: &Change, inline_before: bool) -> Result<(Entry, HashPair)> {
    let pair = (
        change.before.as_deref().map(hash),
        change.after.as_deref().map(hash),
    );
    build_entry_with_hashes(change, pair, inline_before)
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

fn write_flat_manifest(root: &Path, id: Uuid, line: &[u8], strict: bool) -> Result<File> {
    struct CleanupGuard(Option<PathBuf>);
    impl Drop for CleanupGuard {
        fn drop(&mut self) {
            if let Some(p) = self.0.take() {
                let _ = fs::remove_file(p);
            }
        }
    }
    let path = flat_path(root, id);
    let (tmp, mut tmp_file) = ensure_dir_on_not_found(root, || changes::create_temp_file(root))?;
    let mut tmp_guard = CleanupGuard(Some(tmp.clone()));
    let write_res = tmp_file
        .write_all(line)
        .and_then(|()| if strict { tmp_file.sync_all() } else { Ok(()) });
    drop(tmp_file);
    write_res?;
    #[cfg(unix)]
    {
        match fs::hard_link(&tmp, &path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                tmp_guard.0 = None;
            }
            Err(e) if is_hard_link_unsupported(&e) => {
                if path.exists() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("journal manifest already exists: {}", path.display()),
                    )
                    .into());
                }
                fs::rename(&tmp, &path)?;
                tmp_guard.0 = None;
            }
            Err(e) => return Err(e.into()),
        }
    }
    #[cfg(windows)]
    {
        if path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("journal manifest already exists: {}", path.display()),
            )
            .into());
        }
        match fs::hard_link(&tmp, &path) {
            Ok(()) => {
                let _ = fs::remove_file(&tmp);
                tmp_guard.0 = None;
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => return Err(e.into()),
            Err(_) => {
                use std::os::windows::ffi::OsStrExt;
                use windows_sys::Win32::Storage::FileSystem::{
                    MOVEFILE_WRITE_THROUGH, MoveFileExW,
                };
                let mut dst: Vec<u16> = path.as_os_str().encode_wide().collect();
                dst.push(0);
                let mut src: Vec<u16> = tmp.as_os_str().encode_wide().collect();
                src.push(0);
                // Omit MOVEFILE_REPLACE_EXISTING so an existing manifest can never be clobbered.
                let flags = if strict { MOVEFILE_WRITE_THROUGH } else { 0 };
                let ok = unsafe { MoveFileExW(src.as_ptr(), dst.as_ptr(), flags) };
                if ok == 0 {
                    let err = std::io::Error::last_os_error();
                    // ERROR_FILE_EXISTS (80) / ERROR_ALREADY_EXISTS (183)
                    if matches!(err.raw_os_error(), Some(80) | Some(183)) {
                        return Err(std::io::Error::new(
                            std::io::ErrorKind::AlreadyExists,
                            format!("journal manifest already exists: {}", path.display()),
                        )
                        .into());
                    }
                    return Err(err.into());
                }
                tmp_guard.0 = None;
            }
        }
    }
    #[cfg(not(any(unix, windows)))]
    {
        if path.exists() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::AlreadyExists,
                format!("journal manifest already exists: {}", path.display()),
            )
            .into());
        }
        fs::rename(&tmp, &path)?;
        tmp_guard.0 = None;
    }
    let mut path_guard = CleanupGuard(Some(path.clone()));
    #[cfg(not(windows))]
    if strict {
        File::open(root)?.sync_all()?;
    }
    let append_handle = OpenOptions::new().append(true).open(&path)?;
    path_guard.0 = None;
    Ok(append_handle)
}

enum FlatAttempt {
    Ready(Box<PreparedJournal>),
    Fallback(Option<Vec<HashPair>>),
}

fn try_prepare_flat(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    strict: bool,
) -> Result<FlatAttempt> {
    let total_before: usize = changes
        .iter()
        .map(|c| c.before.as_ref().map_or(0, Vec::len))
        .sum();
    let can_inline = total_before <= INLINE_BEFORE_TOTAL_LIMIT
        && changes.iter().all(|c| {
            c.before
                .as_ref()
                .is_none_or(|b| b.len() <= INLINE_BEFORE_FILE_LIMIT && changes::text(b).is_ok())
        });
    if !can_inline {
        return Ok(FlatAttempt::Fallback(None));
    }

    let mut files = Vec::with_capacity(changes.len());
    let mut hashes = Vec::with_capacity(changes.len());
    for c in changes {
        let (entry, pair) = build_entry_and_hashes(c, true)?;
        hashes.push(pair);
        files.push(entry);
    }
    let m = Manifest {
        version: 3,
        task_id: id,
        owner: owner.into(),
        files,
        phase: Phase::Prepared,
    };
    let line = encode_json_line(&m)?;
    // Fall back to directory-backed `{id}/{i}.before` when JSON escaping inflates the
    // manifest past half the reader cap, preventing unreadable >2 MiB flat manifests.
    if line.len() > MAX_MANIFEST_BYTES / 2 {
        return Ok(FlatAttempt::Fallback(Some(hashes)));
    }
    let f = write_flat_manifest(root, id, &line, strict)?;
    let len = line.len() as u64;
    Ok(FlatAttempt::Ready(Box::new(PreparedJournal {
        manifest: m,
        hashes,
        handle: Some(f),
        disk_bytes: len,
        manifest_len: len,
    })))
}

fn prepare_directory(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    strict: bool,
    precomputed_hashes: Option<Vec<HashPair>>,
) -> Result<PreparedJournal> {
    struct DirCleanupGuard(Option<PathBuf>);
    impl Drop for DirCleanupGuard {
        fn drop(&mut self) {
            if let Some(dir) = self.0.take() {
                let _ = fs::remove_dir_all(dir);
            }
        }
    }
    let directory = root.join(id.to_string());
    ensure_dir_on_not_found(root, || fs::create_dir(&directory))?;
    let mut dir_guard = DirCleanupGuard(Some(directory.clone()));
    #[cfg(not(windows))]
    if strict {
        File::open(root)?.sync_all()?;
    }
    let mut files = Vec::with_capacity(changes.len());
    let mut hashes = Vec::with_capacity(changes.len());
    let mut pre_iter = precomputed_hashes.into_iter().flatten();
    let mut disk_bytes = 0u64;
    for (i, c) in changes.iter().enumerate() {
        if let Some(b) = &c.before {
            let mut f = OpenOptions::new()
                .write(true)
                .create_new(true)
                .open(directory.join(format!("{i}.before")))?;
            f.write_all(b)?;
            if strict {
                f.sync_all()?;
            }
            disk_bytes += b.len() as u64;
        }
        let (entry, pair) = match pre_iter.next() {
            Some(existing) => build_entry_with_hashes(c, existing, false)?,
            None => build_entry_and_hashes(c, false)?,
        };
        hashes.push(pair);
        files.push(entry);
    }
    let m = Manifest {
        version: 3,
        task_id: id,
        owner: owner.into(),
        files,
        phase: Phase::Prepared,
    };
    let manifest_len = persist_manifest_dir(root, &m, strict)?;
    disk_bytes += manifest_len;
    dir_guard.0 = None;
    Ok(PreparedJournal {
        manifest: m,
        hashes,
        handle: None,
        disk_bytes,
        manifest_len,
    })
}

pub(super) fn prepare_inner(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    durability: Durability,
) -> Result<PreparedJournal> {
    let strict = durability.is_strict();
    let precomputed = match try_prepare_flat(root, id, owner, changes, strict)? {
        FlatAttempt::Ready(prepared) => return Ok(*prepared),
        FlatAttempt::Fallback(hashes) => hashes,
    };
    prepare_directory(root, id, owner, changes, strict, precomputed)
}

#[cfg(test)]
pub(super) fn prepare(root: &Path, id: Uuid, owner: &str, changes: &[Change]) -> Result<Manifest> {
    Ok(prepare_inner(root, id, owner, changes, Durability::Balanced)?.manifest)
}

pub(super) fn load(root: &Path, id: Uuid, owner: &str) -> Result<Manifest> {
    let file = match fs::File::open(flat_path(root, id)) {
        Ok(f) => f,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            fs::File::open(manifest_path(root, id))?
        }
        Err(e) => return Err(e.into()),
    };
    let mut bytes = Vec::with_capacity(
        file.metadata()
            .ok()
            .map_or(0, |m| (m.len() as usize).min(MAX_MANIFEST_BYTES + 1)),
    );
    file.take(MAX_MANIFEST_BYTES as u64 + 1)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_MANIFEST_BYTES {
        return Err(Failure::new(
            Code::InvalidState,
            "Oversized recovery manifest",
            "Inspect private storage.",
        ));
    }
    let mut raw_lines = bytes
        .split(|&b| b == b'\n')
        .map(|l| l.trim_ascii())
        .filter(|l| !l.is_empty());
    let first_bytes = raw_lines.next().ok_or_else(|| {
        Failure::new(
            Code::InvalidState,
            "Empty recovery manifest",
            "Inspect the recovery manifest before proceeding.",
        )
    })?;
    let first = std::str::from_utf8(first_bytes).map_err(|e| {
        Failure::new(
            Code::InvalidState,
            e.to_string(),
            "Inspect the recovery manifest before proceeding.",
        )
    })?;
    let mut m: Manifest = serde_json::from_str(first).map_err(|e| {
        Failure::new(
            Code::InvalidState,
            e.to_string(),
            "Inspect the recovery manifest before proceeding.",
        )
    })?;
    // Tolerate truncated UTF-8 or truncated JSON on the trailing delta line after an abrupt crash.
    if let Some(second_bytes) = raw_lines.next()
        && let Ok(second) = std::str::from_utf8(second_bytes)
        && let Ok(delta) = serde_json::from_str::<FinishDelta>(second)
    {
        m.phase = Phase::Finished {
            receipt: delta.finished,
        };
    }
    if m.version != 3 || m.task_id != id || m.owner != owner {
        return Err(Failure::new(
            Code::NotFound,
            "Recovery journal not found",
            "Use an owned task_id with retained recovery data.",
        ));
    }
    Ok(m)
}

pub fn disk_usage(path: &Path) -> Result<u64> {
    let entries = match fs::read_dir(path) {
        Ok(e) => e,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(0),
        Err(e) => return Err(e.into()),
    };
    let mut bytes = 0;
    for entry in entries {
        let entry = entry?;
        let m = entry.metadata()?;
        if !m.is_file() {
            return Err(Failure::new(
                Code::InvalidState,
                "Unexpected directory in recovery journal",
                "Inspect private recovery storage.",
            ));
        }
        bytes += m.len();
    }
    Ok(bytes)
}
fn remove_non_symlink(
    path: &Path,
    link_msg: &'static str,
    remove_fn: impl FnOnce(&Path) -> std::io::Result<()>,
) -> Result<()> {
    match fs::symlink_metadata(path) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e.into()),
        Ok(m) if m.file_type().is_symlink() => Err(Failure::new(
            Code::InvalidState,
            link_msg,
            "Inspect private storage before cleanup.",
        )),
        Ok(_) => match remove_fn(path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
            Err(e) => Err(e.into()),
        },
    }
}

pub fn remove(root: &Path, id: Uuid) -> Result<()> {
    let flat_res = remove_non_symlink(&flat_path(root, id), "Recovery file is a link", |p| {
        fs::remove_file(p)
    });
    let dir_res = remove_non_symlink(
        &root.join(id.to_string()),
        "Recovery directory is a link",
        |p| fs::remove_dir_all(p),
    );
    let rev_res = remove_non_symlink(
        &reverted_path(root, id),
        "Recovery reverted marker is a link",
        |p| fs::remove_file(p),
    );
    flat_res.and(dir_res).and(rev_res)
}

fn read_non_symlink_dir(dir: &Path) -> Option<fs::ReadDir> {
    let meta = fs::symlink_metadata(dir).ok()?;
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return None;
    }
    fs::read_dir(dir).ok()
}

fn sweep_temp_files_in_dir(dir: &Path) {
    let Some(entries) = read_non_symlink_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if !name.starts_with(".reach-tmp-") {
            continue;
        }
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() || !meta.is_file() {
            continue;
        }
        let _ = fs::remove_file(&path);
    }
}

/// Remove orphaned temporary files, incomplete journal directories missing `manifest.json`,
/// and recovery journals whose task IDs are no longer in `known_live_ids`.
/// Strictly uses `symlink_metadata` and never follows symbolic links.
pub(crate) fn sweep_orphans(
    tasks_dir: &Path,
    recovery_root: &Path,
    known_live_ids: &std::collections::HashSet<Uuid>,
) {
    sweep_temp_files_in_dir(tasks_dir);

    let Some(entries) = read_non_symlink_dir(recovery_root) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let Ok(meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if meta.file_type().is_symlink() {
            continue;
        }
        let Some(name) = entry.file_name().to_str().map(str::to_owned) else {
            continue;
        };
        if name.starts_with(".reach-tmp-") {
            if meta.is_file() {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if meta.is_file() {
            if let Some(stem) = name
                .strip_suffix(".json")
                .or_else(|| name.strip_suffix(".reverted"))
                && let Ok(id) = Uuid::parse_str(stem)
                && !known_live_ids.contains(&id)
            {
                let _ = fs::remove_file(&path);
            }
            continue;
        }
        if meta.is_dir()
            && let Ok(id) = Uuid::parse_str(&name)
        {
            let manifest = path.join("manifest.json");
            let has_manifest = fs::symlink_metadata(&manifest)
                .is_ok_and(|m| !m.file_type().is_symlink() && m.is_file());
            if !known_live_ids.contains(&id) || !has_manifest {
                let _ = fs::remove_dir_all(&path);
            } else {
                sweep_temp_files_in_dir(&path);
            }
        }
    }
}
