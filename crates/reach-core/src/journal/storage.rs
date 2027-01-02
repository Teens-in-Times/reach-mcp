//! Journal manifest storage, streaming serialization, atomic publication, and orphan cleanup.

use crate::{
    changes::{self, Change, Receipt},
    error::{Code, Failure, Result},
    types::{Durability, Version},
    util::hash,
};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufWriter, Read, Write},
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

pub(super) struct PreparedJournal {
    pub(super) manifest: Option<Manifest>,
    pub(super) hashes: Vec<HashPair>,
    pub(super) handle: Option<File>,
    pub(super) disk_bytes: u64,
    pub(super) manifest_len: u64,
}

type HashPair = (Option<String>, Option<String>);

pub(super) fn flat_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(format!("{id}.json"))
}

pub(super) fn manifest_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(id.to_string()).join("manifest.json")
}

fn reverted_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(format!("{id}.reverted"))
}

/// Outcome of streaming a newline-delimited JSON manifest under a strict byte ceiling.
enum StreamWrite {
    Ok(u64),
    LimitExceeded,
}

/// Encapsulates buffered, byte-capped streaming JSON serialization directly to a file handle.
struct ManifestWriter<'a> {
    inner: BufWriter<&'a mut File>,
    written: usize,
    limit: usize,
    exceeded: bool,
}

impl<'a> ManifestWriter<'a> {
    fn new(file: &'a mut File, limit: usize) -> Self {
        Self {
            inner: BufWriter::new(file),
            written: 0,
            limit,
            exceeded: false,
        }
    }

    fn write_json_line(mut self, value: &impl Serialize) -> Result<StreamWrite> {
        let ser_res = serde_json::to_writer(&mut self, value);
        if self.exceeded {
            return Ok(StreamWrite::LimitExceeded);
        }
        ser_res.map_err(|e| {
            if let Some(io_kind) = e.io_error_kind() {
                Failure::new(
                    Code::Io,
                    e.to_string(),
                    format!("Inspect recovery storage ({io_kind:?})."),
                )
            } else {
                Failure::new(Code::Internal, e.to_string(), "Inspect recovery storage.")
            }
        })?;
        if let Err(e) = self.write_all(b"\n") {
            if self.exceeded {
                return Ok(StreamWrite::LimitExceeded);
            }
            return Err(e.into());
        }
        self.flush()?;
        Ok(StreamWrite::Ok(self.written as u64))
    }
}

impl Write for ManifestWriter<'_> {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        if self.written.saturating_add(buf.len()) > self.limit {
            self.exceeded = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "Recovery manifest exceeds size limit",
            ));
        }
        let n = self.inner.write(buf)?;
        self.written += n;
        Ok(n)
    }

    fn flush(&mut self) -> std::io::Result<()> {
        self.inner.flush()
    }
}

fn write_json_line_capped(
    file: &mut File,
    value: &impl Serialize,
    limit: usize,
) -> Result<StreamWrite> {
    ManifestWriter::new(file, limit).write_json_line(value)
}

pub(in crate::journal) fn encode_json_line(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect recovery storage."))?;
    bytes.push(b'\n');
    Ok(bytes)
}

pub(crate) fn is_reverted(root: &Path, id: Uuid) -> bool {
    fs::symlink_metadata(reverted_path(root, id)).is_ok_and(|m| m.is_file())
}

fn write_reverted_marker(root: &Path, id: Uuid) -> std::io::Result<()> {
    let (tmp, mut f) = crate::changes::create_temp_file(root)?;
    let mut tmp_guard = CleanupGuard(Some(tmp.clone()));
    f.write_all(b"1")?;
    f.sync_all()?;
    drop(f);
    let target = reverted_path(root, id);
    #[cfg(windows)]
    let move_res = crate::changes::atomic_replace_existing(&target, &tmp, true);
    #[cfg(not(windows))]
    let move_res = fs::rename(&tmp, &target);
    move_res?;
    tmp_guard.0 = None;
    #[cfg(not(windows))]
    File::open(root)?.sync_all()?;
    Ok(())
}

pub(crate) fn mark_reverted(root: &Path, ids: &[Uuid]) -> (Vec<Uuid>, Vec<(Uuid, std::io::Error)>) {
    let mut persisted = Vec::with_capacity(ids.len());
    let mut failed = Vec::new();
    for &id in ids {
        match write_reverted_marker(root, id) {
            Ok(()) => persisted.push(id),
            Err(e) => failed.push((id, e)),
        }
    }
    (persisted, failed)
}

pub(crate) fn exists(root: &Path, id: Uuid) -> bool {
    fs::symlink_metadata(flat_path(root, id)).is_ok_and(|m| m.is_file())
        || fs::symlink_metadata(manifest_path(root, id)).is_ok_and(|m| m.is_file())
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

pub(in crate::journal) fn load(root: &Path, id: Uuid, owner: &str) -> Result<Manifest> {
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

/// Borrowing manifest view used to stream flat manifests directly from `&[Change]` slices
/// without cloning `before_inline` strings or buffering the full JSON line in a `Vec<u8>`.
#[derive(Serialize)]
struct EntryRef<'a> {
    path: &'a Path,
    before: Version,
    proposed: Version,
    #[serde(skip_serializing_if = "Option::is_none")]
    before_inline: Option<&'a str>,
}

#[derive(Serialize)]
struct ManifestRef<'a> {
    version: u8,
    task_id: Uuid,
    owner: &'a str,
    files: &'a [EntryRef<'a>],
    status: &'static str,
}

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

fn build_entry_with_hashes(change: &Change, pair: HashPair) -> (Entry, HashPair) {
    let before = pair
        .0
        .as_ref()
        .map_or(Version::Absent, |s| Version::Present { sha256: s.clone() });
    let proposed = pair
        .1
        .as_ref()
        .map_or(Version::Absent, |s| Version::Present { sha256: s.clone() });
    (
        Entry {
            path: change.path.clone(),
            before,
            proposed,
            before_inline: None,
        },
        pair,
    )
}

fn build_entry_and_hashes(change: &Change) -> (Entry, HashPair) {
    let pair = (
        change.before.as_deref().map(hash),
        change.after.as_deref().map(hash),
    );
    build_entry_with_hashes(change, pair)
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
    if total_before > INLINE_BEFORE_TOTAL_LIMIT {
        return Ok(FlatAttempt::Fallback(None));
    }

    let mut inline_texts = Vec::with_capacity(changes.len());
    for c in changes {
        match c.before.as_deref() {
            Some(b) if b.len() <= INLINE_BEFORE_FILE_LIMIT => match changes::text(b) {
                Ok(text) => inline_texts.push(Some(text)),
                Err(_) => return Ok(FlatAttempt::Fallback(None)),
            },
            Some(_) => return Ok(FlatAttempt::Fallback(None)),
            None => inline_texts.push(None),
        }
    }

    let mut hashes = Vec::with_capacity(changes.len());
    let mut entry_refs = Vec::with_capacity(changes.len());
    for (c, before_inline) in changes.iter().zip(inline_texts) {
        let pair = (c.before.as_deref().map(hash), c.after.as_deref().map(hash));
        let before = pair
            .0
            .as_ref()
            .map_or(Version::Absent, |s| Version::Present { sha256: s.clone() });
        let proposed = pair
            .1
            .as_ref()
            .map_or(Version::Absent, |s| Version::Present { sha256: s.clone() });
        entry_refs.push(EntryRef {
            path: &c.path,
            before,
            proposed,
            before_inline,
        });
        hashes.push(pair);
    }

    let manifest_ref = ManifestRef {
        version: 3,
        task_id: id,
        owner,
        files: &entry_refs,
        status: "prepared",
    };

    let (tmp, mut tmp_file) = ensure_dir_on_not_found(root, || changes::create_temp_file(root))?;
    let mut tmp_guard = CleanupGuard(Some(tmp.clone()));
    // Fall back to directory-backed `{id}/{i}.before` when JSON escaping inflates the
    // manifest past half the reader cap, preventing unreadable >2 MiB flat manifests.
    let len = match write_json_line_capped(&mut tmp_file, &manifest_ref, MAX_MANIFEST_BYTES / 2)? {
        StreamWrite::Ok(len) => len,
        StreamWrite::LimitExceeded => {
            drop(tmp_file);
            return Ok(FlatAttempt::Fallback(Some(hashes)));
        }
    };
    if strict {
        tmp_file.sync_all()?;
    }
    drop(tmp_file);

    let path = flat_path(root, id);
    let f = publish_flat_manifest(root, &tmp, &mut tmp_guard, &path, strict)?;
    Ok(FlatAttempt::Ready(Box::new(PreparedJournal {
        manifest: None,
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
    let directory = root.join(id.to_string());
    ensure_dir_on_not_found(root, || fs::create_dir(&directory))?;
    let dir_guard = scopeguard::guard(directory.clone(), |dir| {
        let _ = fs::remove_dir_all(dir);
    });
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
            Some(existing) => build_entry_with_hashes(c, existing),
            None => build_entry_and_hashes(c),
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
    scopeguard::ScopeGuard::into_inner(dir_guard);
    Ok(PreparedJournal {
        manifest: Some(m),
        hashes,
        handle: None,
        disk_bytes,
        manifest_len,
    })
}

pub(in crate::journal) fn prepare_inner(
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
pub(in crate::journal) fn prepare(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
) -> Result<Manifest> {
    let prepared = prepare_inner(root, id, owner, changes, Durability::Balanced)?;
    match prepared.manifest {
        Some(m) => Ok(m),
        None => super::load(root, id, owner),
    }
}

struct CleanupGuard(pub(super) Option<PathBuf>);
impl Drop for CleanupGuard {
    fn drop(&mut self) {
        if let Some(p) = self.0.take() {
            let _ = fs::remove_file(p);
        }
    }
}

pub(in crate::journal) fn persist_manifest_dir(
    root: &Path,
    m: &Manifest,
    strict: bool,
) -> Result<u64> {
    let dir = root.join(m.task_id.to_string());
    let (tmp, mut f) = changes::create_temp_file(&dir)?;
    let mut tmp_guard = CleanupGuard(Some(tmp.clone()));
    let len = match write_json_line_capped(&mut f, m, MAX_MANIFEST_BYTES)? {
        StreamWrite::Ok(len) => len,
        StreamWrite::LimitExceeded => {
            drop(f);
            return Err(Failure::new(
                Code::InvalidState,
                "Recovery manifest exceeds size limit",
                "Inspect the returned per-file receipt before repeating any action.",
            ));
        }
    };
    if strict {
        f.sync_all()?;
    }
    drop(f);
    let target = manifest_path(root, m.task_id);
    #[cfg(windows)]
    let move_res = changes::atomic_replace_existing(&target, &tmp, strict);
    #[cfg(not(windows))]
    let move_res = fs::rename(&tmp, &target);
    if let Err(e) = move_res {
        return Err(e.into());
    }
    tmp_guard.0 = None;
    #[cfg(not(windows))]
    if strict {
        File::open(&dir)?.sync_all()?;
    }
    Ok(len)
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

fn publish_flat_manifest(
    #[cfg_attr(windows, allow(unused_variables))] root: &Path,
    tmp: &Path,
    tmp_guard: &mut CleanupGuard,
    path: &Path,
    strict: bool,
) -> Result<File> {
    #[cfg(unix)]
    {
        match fs::hard_link(tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(tmp);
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
                fs::rename(tmp, path)?;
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
        match fs::hard_link(tmp, path) {
            Ok(()) => {
                let _ = fs::remove_file(tmp);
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
        fs::rename(tmp, path)?;
        tmp_guard.0 = None;
    }
    let mut path_guard = CleanupGuard(Some(path.to_path_buf()));
    #[cfg(not(windows))]
    if strict {
        File::open(root)?.sync_all()?;
    }
    let append_handle = OpenOptions::new().append(true).open(path)?;
    path_guard.0 = None;
    Ok(append_handle)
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
