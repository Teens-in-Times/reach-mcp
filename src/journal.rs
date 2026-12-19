//! Durable before-images precede workspace writes. Recovery is explicit and version-guarded.
//! A journal is recovery material, not evidence of crash-atomic filesystem mutation.
use crate::{
    changes::{self, Change, Receipt},
    config::Durability,
    error::{Code, Failure, Result},
    files::hash,
    policy::Policy,
};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    path::{Path, PathBuf},
};
use uuid::Uuid;

const INLINE_BEFORE_FILE_LIMIT: usize = 256 * 1024;
const INLINE_BEFORE_TOTAL_LIMIT: usize = 512 * 1024;
const MAX_MANIFEST_BYTES: usize = 2 * 1024 * 1024;

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Version {
    Absent,
    Present { sha256: String },
}
impl Version {
    pub fn of(bytes: Option<&[u8]>) -> Self {
        bytes.map_or(Self::Absent, |b| Self::Present { sha256: hash(b) })
    }
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Entry {
    path: PathBuf,
    before: Version,
    proposed: Version,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    before_inline: Option<String>,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct FinishDelta {
    finished: Receipt,
}
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
enum Phase {
    Prepared,
    Finished { receipt: Receipt },
}
#[derive(Debug, Clone, Serialize, Deserialize)]
struct Manifest {
    version: u8,
    task_id: Uuid,
    owner: String,
    files: Vec<Entry>,
    #[serde(flatten)]
    phase: Phase,
}
#[derive(Debug, Serialize)]
pub struct InspectedFile {
    pub path: PathBuf,
    pub before: Version,
    pub proposed: Version,
    pub current: Version,
    pub matches_before: bool,
    pub matches_proposed: bool,
}
#[derive(Debug, Serialize)]
pub struct Inspection {
    pub source_task_id: Uuid,
    pub files: Vec<InspectedFile>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_receipt: Option<Receipt>,
}
pub struct Commit {
    pub receipt: Receipt,
    pub recording_error: Option<Failure>,
    pub disk_bytes: u64,
}

fn flat_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(format!("{id}.json"))
}
fn manifest_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(id.to_string()).join("manifest.json")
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
fn encode_json_line(value: &impl Serialize) -> Result<Vec<u8>> {
    let mut bytes = serde_json::to_vec(value)
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect recovery storage."))?;
    bytes.push(b'\n');
    Ok(bytes)
}

fn persist_manifest_dir(root: &Path, m: &Manifest, strict: bool) -> Result<u64> {
    let dir = root.join(m.task_id.to_string());
    let bytes = encode_json_line(m)?;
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

struct PreparedJournal {
    manifest: Manifest,
    hashes: Vec<(Option<String>, Option<String>)>,
    handle: Option<File>,
    disk_bytes: u64,
    manifest_len: u64,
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

fn build_entry_and_hashes(change: &Change, inline_before: bool) -> Result<(Entry, HashPair)> {
    let b_hash = change.before.as_deref().map(hash);
    let a_hash = change.after.as_deref().map(hash);
    let before_inline = if inline_before {
        match change.before.as_deref() {
            Some(b) => Some(changes::text(b)?.to_owned()),
            None => None,
        }
    } else {
        None
    };
    let before = b_hash
        .as_ref()
        .map_or(Version::Absent, |s| Version::Present { sha256: s.clone() });
    let proposed = a_hash
        .as_ref()
        .map_or(Version::Absent, |s| Version::Present { sha256: s.clone() });
    Ok((
        Entry {
            path: change.path.clone(),
            before,
            proposed,
            before_inline,
        },
        (b_hash, a_hash),
    ))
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
                if path.exists() {
                    return Err(std::io::Error::new(
                        std::io::ErrorKind::AlreadyExists,
                        format!("journal manifest already exists: {}", path.display()),
                    )
                    .into());
                }
                changes::atomic_replace_existing(&path, &tmp, strict)?;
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

fn try_prepare_flat(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    strict: bool,
) -> Result<Option<PreparedJournal>> {
    let total_before: usize = changes
        .iter()
        .map(|c| c.before.as_ref().map_or(0, Vec::len))
        .sum();
    let can_inline = total_before <= INLINE_BEFORE_TOTAL_LIMIT
        && changes.iter().all(|c| {
            c.before
                .as_ref()
                .is_none_or(|b| b.len() <= INLINE_BEFORE_FILE_LIMIT)
        });
    if !can_inline {
        return Ok(None);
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
        return Ok(None);
    }
    let f = write_flat_manifest(root, id, &line, strict)?;
    let len = line.len() as u64;
    Ok(Some(PreparedJournal {
        manifest: m,
        hashes,
        handle: Some(f),
        disk_bytes: len,
        manifest_len: len,
    }))
}

fn prepare_directory(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    strict: bool,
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
    let mut files = Vec::with_capacity(changes.len());
    let mut hashes = Vec::with_capacity(changes.len());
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
        let (entry, pair) = build_entry_and_hashes(c, false)?;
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

fn prepare_inner(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    durability: Durability,
) -> Result<PreparedJournal> {
    let strict = durability.is_strict();
    if let Some(prepared) = try_prepare_flat(root, id, owner, changes, strict)? {
        return Ok(prepared);
    }
    prepare_directory(root, id, owner, changes, strict)
}

#[cfg(test)]
fn prepare(root: &Path, id: Uuid, owner: &str, changes: &[Change]) -> Result<Manifest> {
    Ok(prepare_inner(root, id, owner, changes, Durability::Balanced)?.manifest)
}

pub fn commit(root: &Path, id: Uuid, owner: &str, changes: &[Change]) -> Result<Commit> {
    commit_with_durability(root, id, owner, changes, Durability::Balanced)
}

pub fn commit_with_durability(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    durability: Durability,
) -> Result<Commit> {
    changes::validate(changes)?;
    let mut prepared = prepare_inner(root, id, owner, changes, durability).map_err(|e| {
        Failure::new(
            e.code,
            format!("Cannot prepare durable before-images: {}", e.message),
            "This operation did not modify workspace files. Fix recovery storage before submitting distinct new work.",
        )
    })?;
    let receipt = changes::execute_prepared(changes, &prepared.hashes, durability)?;
    finish_commit(root, &mut prepared, receipt, durability)
}

#[cfg(test)]
#[cfg_attr(not(windows), allow(dead_code))]
fn commit_with(
    root: &Path,
    id: Uuid,
    owner: &str,
    changes: &[Change],
    apply: impl FnOnce(&[Change]) -> Result<Receipt>,
) -> Result<Commit> {
    changes::validate(changes)?;
    let mut prepared = prepare_inner(root, id, owner, changes, Durability::Balanced).map_err(|e| {
        Failure::new(
            e.code,
            format!("Cannot prepare durable before-images: {}", e.message),
            "This operation did not modify workspace files. Fix recovery storage before submitting distinct new work.",
        )
    })?;
    // No workspace write can happen before every before-image and the manifest are written.
    let receipt = apply(changes)?;
    finish_commit(root, &mut prepared, receipt, Durability::Balanced)
}

fn finish_commit(
    root: &Path,
    prepared: &mut PreparedJournal,
    receipt: Receipt,
    durability: Durability,
) -> Result<Commit> {
    let strict = durability.is_strict();
    let rec_res: Result<u64> = (|| -> Result<u64> {
        if let Some(mut handle) = prepared.handle.take() {
            let line = encode_json_line(&FinishDelta {
                finished: receipt.clone(),
            })?;
            handle.write_all(&line)?;
            if strict {
                handle.sync_all()?;
            }
            Ok(prepared.disk_bytes + line.len() as u64)
        } else {
            prepared.manifest.phase = Phase::Finished {
                receipt: receipt.clone(),
            };
            let new_manifest_len = persist_manifest_dir(root, &prepared.manifest, strict)?;
            Ok(prepared.disk_bytes.saturating_sub(prepared.manifest_len) + new_manifest_len)
        }
    })();
    let (disk_bytes, recording_error) = match rec_res {
        Ok(b) => (b, None),
        Err(e) => (
            prepared.disk_bytes,
            Some(Failure::new(
                Code::DurabilityLost,
                format!("Files were processed but the recovery receipt could not be saved: {e}"),
                "Inspect the returned per-file receipt and Recover before repeating any action.",
            )),
        ),
    };
    Ok(Commit {
        receipt,
        recording_error,
        disk_bytes,
    })
}

fn load(root: &Path, id: Uuid, owner: &str) -> Result<Manifest> {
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
pub fn inspect(root: &Path, id: Uuid, owner: &str, policy: &Policy) -> Result<Inspection> {
    let m = load(root, id, owner)?;
    let mut files = Vec::new();
    for f in m.files {
        let target = policy.check_canonical_no_follow_leaf(&f.path)?;
        let current = Version::of(changes::bytes_no_follow_leaf(&target)?.as_deref());
        files.push(InspectedFile {
            path: crate::policy::clean_path(&target),
            matches_before: f.before == current,
            matches_proposed: f.proposed == current,
            before: f.before,
            proposed: f.proposed,
            current,
        });
    }
    Ok(Inspection {
        source_task_id: id,
        files,
        recorded_receipt: match m.phase {
            Phase::Prepared => None,
            Phase::Finished { receipt } => Some(receipt),
        },
    })
}
fn normalize_windows_version_key(raw: &str) -> String {
    let mut s = raw.replace('/', "\\");
    if let Some(rest) = s.strip_prefix(r"\\?\") {
        if rest.len() >= 4 && rest[..4].eq_ignore_ascii_case("UNC\\") {
            s = format!(r"\\{}", &rest[4..]);
        } else {
            s = rest.to_owned();
        }
    }
    s.to_lowercase()
}
fn normalize_version_key(path: &Path) -> String {
    if cfg!(windows) {
        normalize_windows_version_key(&path.to_string_lossy())
    } else if cfg!(target_os = "macos") {
        path.to_string_lossy().to_lowercase()
    } else {
        path.to_string_lossy().into_owned()
    }
}
pub fn restore_plan(
    root: &Path,
    id: Uuid,
    owner: &str,
    cwd: &Path,
    versions: &BTreeMap<PathBuf, Version>,
    policy: &Policy,
) -> Result<Vec<Change>> {
    let m = load(root, id, owner)?;
    let mut normalized_versions: std::collections::HashMap<String, &Version> =
        std::collections::HashMap::with_capacity(versions.len());
    for (p, v) in versions {
        let resolved = match p.to_str() {
            Some(s) => crate::files::resolve(cwd, s),
            None if p.is_absolute() => p.clone(),
            None => cwd.join(p),
        };
        let canon = policy.check_canonical_no_follow_leaf(&resolved)?;
        let key = normalize_version_key(&canon);
        if normalized_versions.insert(key, v).is_some() {
            return Err(Failure::invalid(format!(
                "Duplicate recovery target path in versions: {}",
                p.display()
            )));
        }
    }
    if normalized_versions.len() != m.files.len() {
        return Err(Failure::invalid(
            "Restore requires an explicit expected version for every journal path",
        ));
    }
    let mut changes = Vec::new();
    for (i, f) in m.files.into_iter().enumerate() {
        let target = policy.check_canonical_no_follow_leaf(&f.path)?;
        let before = changes::bytes_no_follow_leaf(&target)?;
        let expected = normalized_versions
            .get(&normalize_version_key(&target))
            .copied();
        if expected != Some(&Version::of(before.as_deref())) {
            return Err(Failure::conflict(format!(
                "Recovery target changed: {}",
                target.display()
            )));
        }
        let after = match f.before {
            Version::Absent => None,
            Version::Present { sha256 } => {
                let bytes = match f.before_inline {
                    Some(inline) => inline.into_bytes(),
                    None => changes::bytes(&root.join(id.to_string()).join(format!("{i}.before")))?
                        .ok_or_else(|| {
                            Failure::new(
                                Code::InvalidState,
                                "Recovery before-image missing",
                                "Restore from another trusted backup; no workspace write was attempted.",
                            )
                        })?,
                };
                changes::verify(&sha256, &bytes)?;
                Some(bytes)
            }
        };
        if before != after {
            changes.push(Change {
                path: target,
                before,
                after,
            });
        }
    }
    if changes.is_empty() {
        return Err(Failure::new(
            Code::InvalidState,
            "Every file already matches its before-image",
            "No restoration is required.",
        ));
    }
    changes.sort_by_key(|c| c.after.is_none());
    Ok(changes)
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
    flat_res.and(dir_res)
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
            if let Some(stem) = name.strip_suffix(".json")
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn prepared_crash_journal_restores_only_explicit_current_versions() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let root = d.path().join("recovery");
        let file = workspace.join("a");
        fs::write(&file, b"before\r\n").unwrap();
        let id = Uuid::new_v4();
        let changes = vec![Change {
            path: file.clone(),
            before: Some(b"before\r\n".to_vec()),
            after: Some(b"after\r\n".to_vec()),
        }];
        prepare(&root, id, "owner", &changes).unwrap();
        fs::write(&file, b"partial").unwrap();
        let policy = Policy::unrestricted_for_test(&workspace);
        let inspected = inspect(&root, id, "owner", &policy).unwrap();
        assert!(inspected.recorded_receipt.is_none());
        assert!(!inspected.files[0].matches_before);
        let mut versions = BTreeMap::new();
        versions.insert(file.clone(), Version::of(Some(b"partial")));
        let plan = restore_plan(&root, id, "owner", &workspace, &versions, &policy).unwrap();
        fs::write(&file, b"external").unwrap();
        assert!(!changes::execute(&plan, false).unwrap().success);
        assert_eq!(fs::read(&file).unwrap(), b"external");
        versions.insert(file.clone(), Version::of(Some(b"external")));
        let plan = restore_plan(&root, id, "owner", &workspace, &versions, &policy).unwrap();
        assert!(changes::execute(&plan, false).unwrap().success);
        assert_eq!(fs::read(&file).unwrap(), b"before\r\n");
        assert!(inspect(&root, id, "another", &policy).is_err());
    }
    #[test]
    fn finish_commit_reports_durability_lost_when_manifest_write_fails() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let root = d.path().join("recovery");
        let file = workspace.join("big.txt");
        let big = vec![b'a'; INLINE_BEFORE_FILE_LIMIT + 1024];
        fs::write(&file, &big).unwrap();
        let id = Uuid::new_v4();
        let changes = vec![Change {
            path: file.clone(),
            before: Some(big),
            after: Some(b"small".to_vec()),
        }];
        let mut prepared =
            prepare_inner(&root, id, "owner", &changes, Durability::Balanced).unwrap();
        // Remove the journal directory so `persist_manifest_dir` fails during `finish_commit`.
        fs::remove_dir_all(root.join(id.to_string())).unwrap();
        let receipt = Receipt {
            preview: false,
            success: true,
            crash_atomic: false,
            files: vec![],
            error: None,
            cwd: None,
        };
        let commit = finish_commit(&root, &mut prepared, receipt, Durability::Balanced).unwrap();
        assert!(commit.receipt.success);
        let err = commit.recording_error.expect("expected DurabilityLost");
        assert_eq!(err.code, Code::DurabilityLost);
    }
    #[test]
    fn directory_backed_journal_tracks_manifest_len_in_disk_bytes() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let root = d.path().join("recovery");
        let file = workspace.join("big.txt");
        let big = vec![b'x'; INLINE_BEFORE_FILE_LIMIT + 512];
        fs::write(&file, &big).unwrap();
        let id = Uuid::new_v4();
        let changes = vec![Change {
            path: file.clone(),
            before: Some(big),
            after: Some(b"after".to_vec()),
        }];
        let committed = commit(&root, id, "owner", &changes).unwrap();
        assert!(committed.recording_error.is_none());
        let actual = disk_usage_for(&root, id).unwrap();
        assert_eq!(committed.disk_bytes, actual);
    }
    #[test]
    fn control_char_heavy_inline_before_falls_back_to_directory_journal() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let root = d.path().join("recovery");
        let file = workspace.join("ctrl.txt");
        // 200 KiB of 0x01 control chars expands 6x (\u0001) -> ~1.2 MiB > MAX_MANIFEST_BYTES / 2.
        let before = vec![0x01u8; 200 * 1024];
        fs::write(&file, &before).unwrap();
        let id = Uuid::new_v4();
        let changes = vec![Change {
            path: file.clone(),
            before: Some(before.clone()),
            after: Some(b"clean".to_vec()),
        }];
        let committed =
            commit_with_durability(&root, id, "owner", &changes, Durability::Strict).unwrap();
        assert!(committed.recording_error.is_none());
        assert!(!flat_path(&root, id).exists());
        assert!(manifest_path(&root, id).is_file());
        let policy = Policy::unrestricted_for_test(&workspace);
        let inspected = inspect(&root, id, "owner", &policy).unwrap();
        assert!(inspected.recorded_receipt.is_some());
    }
    #[test]
    fn load_tolerates_truncated_utf8_on_trailing_delta_line() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let root = d.path().join("recovery");
        let file = workspace.join("a.txt");
        fs::write(&file, b"before").unwrap();
        let id = Uuid::new_v4();
        let changes = vec![Change {
            path: file.clone(),
            before: Some(b"before".to_vec()),
            after: Some(b"after".to_vec()),
        }];
        prepare_inner(&root, id, "owner", &changes, Durability::Strict).unwrap();
        // Append invalid truncated UTF-8 bytes as a torn line 2.
        let mut f = OpenOptions::new()
            .append(true)
            .open(flat_path(&root, id))
            .unwrap();
        f.write_all(&[b'{', b'"', 0xE4, 0xB8]).unwrap();
        drop(f);
        let m = load(&root, id, "owner").unwrap();
        assert!(matches!(m.phase, Phase::Prepared));
    }
    #[test]
    fn normalize_windows_version_key_maps_unc_verbatim_prefix() {
        assert_eq!(
            normalize_windows_version_key(r"\\?\UNC\Server\Share\dir\File.txt"),
            normalize_windows_version_key(r"\\server\share\dir\file.txt")
        );
        assert_eq!(
            normalize_windows_version_key(r"\\?\C:\Users\Alice\a.txt"),
            normalize_windows_version_key(r"c:/users/alice/a.txt")
        );
    }
    #[test]
    fn remove_cleans_both_flat_json_and_leftover_dir() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("recovery");
        fs::create_dir_all(&root).unwrap();
        let id = Uuid::new_v4();
        fs::write(flat_path(&root, id), b"{}\n").unwrap();
        let dir = root.join(id.to_string());
        fs::create_dir_all(&dir).unwrap();
        fs::write(dir.join("0.before"), b"data").unwrap();
        remove(&root, id).unwrap();
        assert!(!flat_path(&root, id).exists());
        assert!(!dir.exists());
    }
    #[test]
    fn restore_plan_resolves_relative_keys_and_rejects_duplicate_normalized_keys() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let root = d.path().join("recovery");
        let file = workspace.join("a.txt");
        fs::write(&file, b"before").unwrap();
        let id = Uuid::new_v4();
        let changes = vec![Change {
            path: file.clone(),
            before: Some(b"before".to_vec()),
            after: Some(b"after".to_vec()),
        }];
        prepare(&root, id, "owner", &changes).unwrap();
        fs::write(&file, b"after").unwrap();
        let policy = Policy::unrestricted_for_test(&workspace);

        // Relative path resolved against cwd succeeds.
        let mut rel_versions = BTreeMap::new();
        rel_versions.insert(PathBuf::from("a.txt"), Version::of(Some(b"after")));
        let plan = restore_plan(&root, id, "owner", &workspace, &rel_versions, &policy).unwrap();
        assert_eq!(plan.len(), 1);

        // Canonical absolute path returned by inspect also succeeds.
        let inspected = inspect(&root, id, "owner", &policy).unwrap();
        let abs_versions: BTreeMap<PathBuf, Version> = inspected
            .files
            .into_iter()
            .map(|f| (f.path, f.current))
            .collect();
        assert_eq!(
            restore_plan(&root, id, "owner", &workspace, &abs_versions, &policy)
                .unwrap()
                .len(),
            1
        );

        // Duplicate normalized keys (`a.txt` and `./a.txt`) must be rejected with InvalidArguments.
        let mut dup_versions = BTreeMap::new();
        dup_versions.insert(PathBuf::from("a.txt"), Version::of(Some(b"after")));
        dup_versions.insert(PathBuf::from("./a.txt"), Version::of(Some(b"after")));
        let err = restore_plan(&root, id, "owner", &workspace, &dup_versions, &policy)
            .err()
            .unwrap();
        assert_eq!(err.code, Code::InvalidArguments);
    }

    #[test]
    fn sweep_orphans_cleans_temps_incomplete_dirs_and_orphans_without_following_symlinks() {
        let d = tempfile::tempdir().unwrap();
        let tasks_dir = d.path().join("tasks");
        let recovery_root = d.path().join("recovery");
        let outside = d.path().join("outside");
        fs::create_dir_all(&tasks_dir).unwrap();
        fs::create_dir_all(&recovery_root).unwrap();
        fs::create_dir_all(&outside).unwrap();

        // Tasks dir temp file vs real record.
        let task_tmp = tasks_dir.join(".reach-tmp-1-deadbeef-1");
        let task_rec = tasks_dir.join("tasks.json");
        fs::write(&task_tmp, b"tmp").unwrap();
        fs::write(&task_rec, b"{}").unwrap();

        // Recovery temp file.
        let rec_tmp = recovery_root.join(".reach-tmp-1-deadbeef-2");
        fs::write(&rec_tmp, b"tmp").unwrap();

        let live_flat = Uuid::new_v4();
        let orphan_flat = Uuid::new_v4();
        let live_dir = Uuid::new_v4();
        let incomplete_dir = Uuid::new_v4();
        let orphan_dir = Uuid::new_v4();

        fs::write(flat_path(&recovery_root, live_flat), b"{}\n").unwrap();
        fs::write(flat_path(&recovery_root, orphan_flat), b"{}\n").unwrap();

        let live_dir_path = recovery_root.join(live_dir.to_string());
        fs::create_dir_all(&live_dir_path).unwrap();
        fs::write(live_dir_path.join("manifest.json"), b"{}\n").unwrap();
        let inner_tmp = live_dir_path.join(".reach-tmp-1-deadbeef-3");
        fs::write(&inner_tmp, b"tmp").unwrap();

        let incomplete_dir_path = recovery_root.join(incomplete_dir.to_string());
        fs::create_dir_all(&incomplete_dir_path).unwrap();
        fs::write(incomplete_dir_path.join("0.before"), b"data").unwrap();

        let orphan_dir_path = recovery_root.join(orphan_dir.to_string());
        fs::create_dir_all(&orphan_dir_path).unwrap();
        fs::write(orphan_dir_path.join("manifest.json"), b"{}\n").unwrap();

        #[cfg(unix)]
        let (outside_file, outside_dir_sentinel, sym_orphan_dir, sym_tmp) = {
            let outside_file = outside.join("keep.txt");
            fs::write(&outside_file, b"secret").unwrap();
            let outside_sub = outside.join("sub");
            fs::create_dir_all(&outside_sub).unwrap();
            let outside_dir_sentinel = outside_sub.join("sentinel.txt");
            fs::write(&outside_dir_sentinel, b"do-not-delete").unwrap();
            let sym_orphan_dir = recovery_root.join(Uuid::new_v4().to_string());
            std::os::unix::fs::symlink(&outside_sub, &sym_orphan_dir).unwrap();
            let sym_tmp = recovery_root.join(".reach-tmp-symlink");
            std::os::unix::fs::symlink(&outside_file, &sym_tmp).unwrap();
            (outside_file, outside_dir_sentinel, sym_orphan_dir, sym_tmp)
        };

        let mut live = std::collections::HashSet::new();
        live.insert(live_flat);
        live.insert(live_dir);
        live.insert(incomplete_dir);

        sweep_orphans(&tasks_dir, &recovery_root, &live);

        assert!(!task_tmp.exists());
        assert!(task_rec.is_file());
        assert!(!rec_tmp.exists());
        assert!(flat_path(&recovery_root, live_flat).is_file());
        assert!(!flat_path(&recovery_root, orphan_flat).exists());
        assert!(live_dir_path.join("manifest.json").is_file());
        assert!(!inner_tmp.exists());
        assert!(!incomplete_dir_path.exists());
        assert!(!orphan_dir_path.exists());

        #[cfg(unix)]
        {
            assert!(outside_file.is_file());
            assert!(outside_dir_sentinel.is_file());
            assert!(fs::symlink_metadata(&sym_orphan_dir).is_ok());
            assert!(fs::symlink_metadata(&sym_tmp).is_ok());
        }
    }

    #[cfg(unix)]
    #[test]
    fn inspect_and_restore_plan_refuse_leaf_symlink() {
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        let root = d.path().join("recovery");
        let file = workspace.join("a.txt");
        let other = workspace.join("other.txt");
        fs::write(&file, b"before").unwrap();
        fs::write(&other, b"secret").unwrap();
        let id = Uuid::new_v4();
        let changes = vec![Change {
            path: file.clone(),
            before: Some(b"before".to_vec()),
            after: Some(b"after".to_vec()),
        }];
        prepare(&root, id, "owner", &changes).unwrap();
        fs::remove_file(&file).unwrap();
        std::os::unix::fs::symlink(&other, &file).unwrap();
        let policy = Policy::unrestricted_for_test(&workspace);
        let err = inspect(&root, id, "owner", &policy).unwrap_err();
        assert_eq!(err.code, Code::PermissionDenied);
        let mut versions = BTreeMap::new();
        versions.insert(PathBuf::from("a.txt"), Version::of(Some(b"secret")));
        let err2 = restore_plan(&root, id, "owner", &workspace, &versions, &policy)
            .err()
            .unwrap();
        assert_eq!(err2.code, Code::PermissionDenied);
    }
    #[cfg(windows)]
    #[test]
    #[ignore = "Child fixture: parent passes an isolated directory and kills it mid-commit"]
    fn crash_during_commit_fixture() {
        let root = PathBuf::from(
            std::env::var_os("REACH_FILE_CRASH_FIXTURE").expect("parent test directory required"),
        );
        let workspace = root.join("workspace");
        let id = Uuid::parse_str(&fs::read_to_string(root.join("id")).unwrap()).unwrap();
        let plan = ["a", "b"]
            .into_iter()
            .map(|name| Change {
                path: workspace.join(name),
                before: Some(format!("before-{name}").into_bytes()),
                after: Some(format!("after-{name}").into_bytes()),
            })
            .collect::<Vec<_>>();
        commit_with(&root.join("recovery"), id, "test", &plan, |changes| {
            changes::execute_with(changes, false, |point| {
                if point == changes::Point::AfterApply(0) {
                    fs::write(root.join("ready"), b"first file committed").unwrap();
                    loop {
                        std::thread::park_timeout(std::time::Duration::from_secs(1));
                    }
                }
                Ok(())
            })
        })
        .unwrap();
    }
    #[cfg(windows)]
    #[test]
    fn actual_executor_death_between_files_leaves_recoverable_before_images() {
        use std::{
            os::windows::process::CommandExt,
            process::Command,
            time::{Duration, Instant},
        };
        let d = tempfile::tempdir().unwrap();
        let workspace = d.path().join("workspace");
        fs::create_dir(&workspace).unwrap();
        for name in ["a", "b"] {
            fs::write(workspace.join(name), format!("before-{name}")).unwrap();
        }
        let id = Uuid::new_v4();
        fs::write(d.path().join("id"), id.to_string()).unwrap();
        let mut child = Command::new(std::env::current_exe().unwrap())
            .args([
                "--ignored",
                "--exact",
                "journal::tests::crash_during_commit_fixture",
            ])
            .env("REACH_FILE_CRASH_FIXTURE", d.path())
            .creation_flags(0x08000000)
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(8);
        while !d.path().join("ready").exists() && Instant::now() < deadline {
            if child.try_wait().unwrap().is_some() {
                break;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        let ready = d.path().join("ready").exists();
        let _ = child.kill();
        child.wait().unwrap();
        assert!(ready, "Child did not reach the actual mid-commit barrier");
        assert_eq!(fs::read(workspace.join("a")).unwrap(), b"after-a");
        assert_eq!(fs::read(workspace.join("b")).unwrap(), b"before-b");
        let policy = Policy::unrestricted_for_test(&workspace);
        let inspection = inspect(&d.path().join("recovery"), id, "test", &policy).unwrap();
        assert!(inspection.recorded_receipt.is_none());
        assert!(inspection.files[0].matches_proposed);
        assert!(inspection.files[1].matches_before);
        let versions = inspection
            .files
            .into_iter()
            .map(|f| (f.path, f.current))
            .collect();
        let restored = restore_plan(
            &d.path().join("recovery"),
            id,
            "test",
            &workspace,
            &versions,
            &policy,
        )
        .unwrap();
        assert!(changes::execute(&restored, false).unwrap().success);
        assert_eq!(fs::read(workspace.join("a")).unwrap(), b"before-a");
        assert_eq!(fs::read(workspace.join("b")).unwrap(), b"before-b");
    }

    #[test]
    fn duplicate_prepare_rejects_overwrite_for_flat_manifest() {
        let d = tempfile::tempdir().unwrap();
        let root = d.path().join("recovery");
        let id = Uuid::new_v4();
        let first = vec![Change {
            path: d.path().join("a.txt"),
            before: Some(b"first-before".to_vec()),
            after: Some(b"first-after".to_vec()),
        }];
        let second = vec![Change {
            path: d.path().join("b.txt"),
            before: Some(b"second-before".to_vec()),
            after: Some(b"second-after".to_vec()),
        }];
        prepare(&root, id, "first-owner", &first).unwrap();
        let err = prepare(&root, id, "second-owner", &second).unwrap_err();
        assert!(
            !err.message.is_empty(),
            "duplicate prepare should return an error"
        );
        let raw = fs::read_to_string(flat_path(&root, id)).unwrap();
        assert!(
            raw.contains("first-owner") && !raw.contains("second-owner"),
            "existing flat manifest must not be overwritten: {raw}"
        );
    }
}
