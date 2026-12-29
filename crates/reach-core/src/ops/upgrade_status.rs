//! Shared upgrade/rollback status persistence, rollback slot inspection, staging manifest types,
//! and release input validation (reused by both CLI and Admin API).

use crate::{
    auth::{
        create_owner_only_temp_file, ensure_private_dir, is_lock_file_held, try_acquire_lock_file,
    },
    config::ReachHome,
    util::now_secs,
};
use anyhow::{Context, Result, bail, ensure};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File},
    io::{Read, Write},
    path::{Path, PathBuf},
};

/// Default GitHub repository used for online self-upgrades.
pub const DEFAULT_UPGRADE_REPO: &str = "Teens-in-Times/reach-mcp";
/// Single-slot rollback directory name inside `install_dir`.
pub const ROLLBACK_DIR_NAME: &str = ".rollback";
/// Metadata filename stored inside `.rollback/`.
pub const ROLLBACK_META_FILE: &str = "rollback.json";
/// Current schema version for `state/upgrade-status.json`.
pub const UPGRADE_STATUS_SCHEMA_VERSION: u32 = 1;
/// Current schema version for Phase 1 -> Phase 2 staged upgrade manifests.
pub const STAGED_MANIFEST_SCHEMA_VERSION: u32 = 1;
/// Upper bound for reading `upgrade-status.json` or `rollback.json`.
pub const MAX_UPGRADE_STATUS_BYTES: u64 = 32 * 1024;
const MAX_ERROR_SUMMARY_CHARS: usize = 512;

#[cfg(windows)]
const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;

/// Operation recorded in `state/upgrade-status.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeOperation {
    Upgrade,
    Rollback,
}

/// Lifecycle phase recorded in `state/upgrade-status.json`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradePhase {
    Preparing,
    Swapping,
    Verifying,
    Succeeded,
    RolledBack,
    Failed,
}

impl UpgradePhase {
    pub fn is_terminal(self) -> bool {
        matches!(self, Self::Succeeded | Self::RolledBack | Self::Failed)
    }

    pub fn is_in_progress(self) -> bool {
        matches!(self, Self::Preparing | Self::Swapping | Self::Verifying)
    }
}

/// Persistent structured upgrade/rollback status written atomically to `<REACH_HOME>/state/upgrade-status.json`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeStatusRecord {
    pub schema_version: u32,
    pub operation: UpgradeOperation,
    pub phase: UpgradePhase,
    pub from_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub to_version: Option<String>,
    pub core_only: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
    pub started_at_unix: u64,
    pub updated_at_unix: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub finished_at_unix: Option<u64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(default)]
    pub files_backed_up: usize,
    #[serde(default)]
    pub pid: u32,
}

impl UpgradeStatusRecord {
    pub fn new(
        operation: UpgradeOperation,
        phase: UpgradePhase,
        from_version: impl Into<String>,
        to_version: Option<String>,
        core_only: bool,
        source: Option<String>,
    ) -> Self {
        let now = now_secs();
        Self {
            schema_version: UPGRADE_STATUS_SCHEMA_VERSION,
            operation,
            phase,
            from_version: from_version.into(),
            to_version,
            core_only,
            source,
            started_at_unix: now,
            updated_at_unix: now,
            finished_at_unix: phase.is_terminal().then_some(now),
            error: None,
            files_backed_up: 0,
            pid: std::process::id(),
        }
    }

    pub fn transition(
        &mut self,
        phase: UpgradePhase,
        error: Option<String>,
        files_backed_up: Option<usize>,
    ) {
        let now = now_secs();
        self.phase = phase;
        self.updated_at_unix = now;
        self.pid = std::process::id();
        if let Some(count) = files_backed_up {
            self.files_backed_up = count;
        }
        self.error = error;
        if phase.is_terminal() {
            self.finished_at_unix = Some(now);
        }
    }
}

/// Single-slot `.rollback/rollback.json` schema shared between CLI writer and Admin API reader.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RollbackMetadata {
    pub from_version: String,
    pub to_version: String,
    pub timestamp_unix: u64,
    pub files: Vec<String>,
    #[serde(default)]
    pub added_files: Vec<String>,
    #[serde(default)]
    pub core_only: bool,
}

/// Read-only summary of the single-slot `.rollback/` backup surfaced by Admin API.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct RollbackSlotSummary {
    pub from_version: String,
    pub to_version: String,
    pub timestamp_unix: u64,
    pub core_only: bool,
    pub file_count: usize,
}

/// Typed manifest emitted by `reach upgrade --stage-only` and consumed by detached Phase 2 cutover.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StagedUpgradeManifest {
    pub schema_version: u32,
    pub staged_archive: PathBuf,
    pub sha256: String,
    pub from_version: String,
    pub target_version: String,
    pub install_dir: PathBuf,
    pub runner_exe: PathBuf,
    pub core_only: bool,
    pub source: String,
}

/// Validate a GitHub `<owner>/<name>` repository identifier.
pub fn validate_github_repo(repo: &str) -> Result<()> {
    let Some((owner, name)) = repo.split_once('/') else {
        bail!("Invalid GitHub repo '{repo}': expected 'owner/repo'");
    };
    let valid_seg = |seg: &str| {
        !seg.is_empty()
            && seg.len() <= 100
            && !seg.starts_with('-')
            && !seg.contains("..")
            && seg
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
    };
    ensure!(
        !name.contains('/') && valid_seg(owner) && valid_seg(name),
        "Invalid GitHub repo '{repo}': expected 'owner/repo'"
    );
    Ok(())
}

/// Validate a GitHub release tag or version label (e.g. `v0.4.7`, `0.4.7-rc.1`).
pub fn validate_release_tag(tag: &str) -> Result<()> {
    ensure!(
        !tag.is_empty()
            && tag.len() <= 64
            && !tag.starts_with('-')
            && !tag.contains("..")
            && tag
                .bytes()
                .next()
                .is_some_and(|b| b.is_ascii_alphanumeric())
            && tag
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-' | b'+')),
        "Invalid release version/tag '{tag}'"
    );
    Ok(())
}

/// Validate and normalize a 64-character hex SHA-256 digest to lowercase.
pub fn validate_sha256_hex(expected_hex: &str) -> Result<String> {
    let expected = expected_hex.trim().to_ascii_lowercase();
    ensure!(
        expected.len() == 64 && expected.bytes().all(|b| b.is_ascii_hexdigit()),
        "Invalid expected SHA-256 digest: '{expected_hex}'"
    );
    Ok(expected)
}

/// Collapse an error chain into a bounded single-line summary safe for status persistence.
fn strip_ansi_sequences(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    let mut chars = s.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                Some('[') => {
                    let _ = chars.next();
                    for c in chars.by_ref() {
                        if ('\x40'..='\x7e').contains(&c) {
                            break;
                        }
                    }
                    continue;
                }
                Some(']') => {
                    let _ = chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            let _ = chars.next();
                            break;
                        }
                    }
                    continue;
                }
                _ => continue,
            }
        }
        out.push(ch);
    }
    out
}

pub fn sanitize_error_summary(err: &anyhow::Error) -> String {
    let raw = strip_ansi_sequences(&format!("{err:#}"));
    let mut single_line = String::with_capacity(raw.len().min(MAX_ERROR_SUMMARY_CHARS));
    let mut prev_ws = false;
    for ch in raw.chars() {
        let is_bidi_or_format = matches!(
            ch,
            '\u{200B}'..='\u{200F}'
                | '\u{202A}'..='\u{202E}'
                | '\u{2060}'..='\u{206F}'
                | '\u{FEFF}'
        );
        let mapped = if ch.is_control() || ch.is_whitespace() || is_bidi_or_format {
            ' '
        } else {
            ch
        };
        if mapped == ' ' {
            if !prev_ws && !single_line.is_empty() {
                single_line.push(' ');
            }
            prev_ws = true;
        } else {
            single_line.push(mapped);
            prev_ws = false;
        }
        if single_line.chars().count() >= MAX_ERROR_SUMMARY_CHARS {
            break;
        }
    }
    single_line.trim().to_owned()
}

fn is_meta_reparse_point(meta: &fs::Metadata) -> bool {
    #[cfg(windows)]
    {
        use std::os::windows::fs::MetadataExt;
        (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0
    }
    #[cfg(not(windows))]
    {
        let _ = meta;
        false
    }
}

/// Return `true` iff `meta` describes a regular file that is neither a symlink nor a Windows reparse point.
pub fn is_meta_regular_non_symlink(meta: &fs::Metadata) -> bool {
    !meta.file_type().is_symlink() && meta.is_file() && !is_meta_reparse_point(meta)
}

/// Return `true` iff `meta` describes a real directory that is neither a symlink nor a Windows
/// reparse point (including NTFS directory junctions / mount points).
pub fn is_meta_dir_non_symlink(meta: &fs::Metadata) -> bool {
    !meta.file_type().is_symlink() && meta.is_dir() && !is_meta_reparse_point(meta)
}

/// Return `true` iff `path` exists as a regular file and is neither a symlink nor a Windows reparse point.
pub fn is_regular_non_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path)
        .map(|meta| is_meta_regular_non_symlink(&meta))
        .unwrap_or(false)
}

/// Bounded regular-file reader that refuses symlinks, reparse points, and FIFOs without blocking.
pub fn read_regular_file_bounded(path: &Path, max_bytes: u64) -> Option<Vec<u8>> {
    #[cfg(unix)]
    let file = {
        use std::os::unix::fs::OpenOptionsExt;
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(crate::util::O_NOFOLLOW | crate::util::O_NONBLOCK)
            .open(path)
            .ok()?
    };
    #[cfg(not(unix))]
    let file = {
        if !is_regular_non_symlink(path) {
            return None;
        }
        File::open(path).ok()?
    };

    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > max_bytes {
        return None;
    }
    let cap = usize::try_from(meta.len()).unwrap_or(0);
    let mut bytes = Vec::with_capacity(cap);
    file.take(max_bytes.saturating_add(1))
        .read_to_end(&mut bytes)
        .ok()?;
    if (bytes.len() as u64) > max_bytes {
        return None;
    }
    Some(bytes)
}

/// Atomically persist `record` to `<REACH_HOME>/state/upgrade-status.json` with owner-only permissions.
pub fn write_upgrade_status(home: &ReachHome, record: &UpgradeStatusRecord) -> Result<()> {
    let state_dir = home.state_dir();
    ensure_private_dir(&state_dir)
        .with_context(|| format!("Failed to create private state dir {}", state_dir.display()))?;
    let status_path = home.upgrade_status_file();
    if let Ok(meta) = fs::symlink_metadata(&status_path) {
        ensure!(
            is_meta_regular_non_symlink(&meta),
            "Refusing to write upgrade status to non-regular or symlinked path {}",
            status_path.display()
        );
    }

    let mut payload = serde_json::to_vec_pretty(record)?;
    payload.push(b'\n');
    let mut temp = create_owner_only_temp_file(&state_dir)?;
    temp.write_all(&payload)?;
    temp.as_file().sync_all()?;
    temp.persist(&status_path)
        .map_err(|e| e.error)
        .with_context(|| format!("Failed to persist {}", status_path.display()))?;
    #[cfg(unix)]
    {
        let _ = File::open(&state_dir).and_then(|dir| dir.sync_all());
    }
    Ok(())
}

fn parse_upgrade_status_bytes(bytes: &[u8], status_path: &Path) -> Result<UpgradeStatusRecord> {
    let record: UpgradeStatusRecord = serde_json::from_slice(bytes)
        .with_context(|| format!("Corrupt JSON in {}", status_path.display()))?;
    ensure!(
        record.schema_version == UPGRADE_STATUS_SCHEMA_VERSION,
        "Unsupported schema_version {} in {}",
        record.schema_version,
        status_path.display()
    );
    Ok(record)
}

fn parse_rollback_metadata_bytes(bytes: &[u8], meta_path: &Path) -> Result<RollbackMetadata> {
    serde_json::from_slice(bytes)
        .with_context(|| format!("Corrupt JSON in {}", meta_path.display()))
}

fn corrupted_file_warning_cache()
-> &'static std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, String>> {
    static CACHE: std::sync::OnceLock<
        std::sync::Mutex<std::collections::HashMap<std::path::PathBuf, String>>,
    > = std::sync::OnceLock::new();
    CACHE.get_or_init(|| std::sync::Mutex::new(std::collections::HashMap::new()))
}

fn emit_deduped_corrupt_warning(path: &Path, warning_line: String) {
    {
        let mut guard = crate::util::lock_reset_on_poison(corrupted_file_warning_cache());
        if guard.get(path).is_some_and(|prev| prev == &warning_line) {
            return;
        }
        if guard.len() >= 32 && !guard.contains_key(path) {
            guard.clear();
        }
        guard.insert(path.to_path_buf(), warning_line.clone());
    }
    eprintln!("{warning_line}");
}

fn clear_corrupt_warning(path: &Path) {
    crate::util::lock_reset_on_poison(corrupted_file_warning_cache()).remove(path);
}

/// Read `<REACH_HOME>/state/upgrade-status.json`, returning `None` on absence, invalid schema, or I/O error,
/// while logging a deduplicated warning if an existing status file contains corrupt JSON or an unsupported schema.
pub fn read_upgrade_status(home: &ReachHome) -> Option<UpgradeStatusRecord> {
    let status_path = home.upgrade_status_file();
    let bytes = read_regular_file_bounded(&status_path, MAX_UPGRADE_STATUS_BYTES)?;
    match parse_upgrade_status_bytes(&bytes, &status_path) {
        Ok(record) => {
            clear_corrupt_warning(&status_path);
            Some(record)
        }
        Err(err) => {
            emit_deduped_corrupt_warning(
                &status_path,
                format!(
                    "Warning: ignoring invalid upgrade status ({}): {}",
                    status_path.display(),
                    sanitize_error_summary(&err)
                ),
            );
            None
        }
    }
}

/// Read `<install_dir>/.rollback/rollback.json` safely, returning `None` if absent, invalid,
/// or missing any listed backed-up file inside `.rollback/` (prevents ghost rollback slots),
/// while emitting a deduplicated sanitized warning when an existing `rollback.json` is corrupt.
pub fn read_rollback_metadata(install_dir: &Path) -> Option<RollbackMetadata> {
    let rollback_dir = install_dir.join(ROLLBACK_DIR_NAME);
    let meta_path = rollback_dir.join(ROLLBACK_META_FILE);
    let bytes = read_regular_file_bounded(&meta_path, MAX_UPGRADE_STATUS_BYTES)?;
    let meta = match parse_rollback_metadata_bytes(&bytes, &meta_path) {
        Ok(m) => m,
        Err(err) => {
            emit_deduped_corrupt_warning(
                &meta_path,
                format!(
                    "Warning: ignoring corrupt rollback metadata ({}): {}",
                    meta_path.display(),
                    sanitize_error_summary(&err)
                ),
            );
            return None;
        }
    };
    if meta.files.is_empty() {
        emit_deduped_corrupt_warning(
            &meta_path,
            format!(
                "Warning: ignoring rollback metadata with empty file list ({})",
                meta_path.display()
            ),
        );
        return None;
    }
    for rel in &meta.files {
        let rel_path = Path::new(rel);
        if rel_path.is_absolute()
            || rel_path
                .components()
                .any(|c| !matches!(c, std::path::Component::Normal(_)))
        {
            let safe_rel = sanitize_error_summary(&anyhow::anyhow!("{rel}"));
            emit_deduped_corrupt_warning(
                &meta_path,
                format!(
                    "Warning: ignoring rollback metadata with unsafe relative path '{}' ({})",
                    safe_rel,
                    meta_path.display()
                ),
            );
            return None;
        }
        if !is_regular_non_symlink(&rollback_dir.join(rel_path)) {
            return None;
        }
    }
    clear_corrupt_warning(&meta_path);
    Some(meta)
}

/// Read a compact read-only summary of `<install_dir>/.rollback/rollback.json` for Admin API responses.
pub fn read_rollback_slot_summary(install_dir: &Path) -> Option<RollbackSlotSummary> {
    let meta = read_rollback_metadata(install_dir)?;
    Some(RollbackSlotSummary {
        from_version: meta.from_version,
        to_version: meta.to_version,
        timestamp_unix: meta.timestamp_unix,
        core_only: meta.core_only,
        file_count: meta.files.len(),
    })
}

/// Return `true` if another Reach upgrade or rollback currently holds `<REACH_HOME>/state/upgrade.lock`.
pub fn is_upgrade_active(home: &ReachHome) -> bool {
    is_lock_file_held(&home.upgrade_lock_file())
}

/// Acquire the exclusive non-blocking upgrade/rollback lock at `<REACH_HOME>/state/upgrade.lock`.
pub fn try_acquire_upgrade_lock(home: &ReachHome) -> Result<File> {
    ensure_private_dir(&home.state_dir()).with_context(|| {
        format!(
            "Failed to create private state dir {}",
            home.state_dir().display()
        )
    })?;
    try_acquire_lock_file(
        &home.upgrade_lock_file(),
        "Another Reach upgrade or rollback is already in progress",
    )
}

/// Best-effort cleanup of stale staged archives and detached runner copies under
/// `<REACH_HOME>/state/upgrade-staging/`. Never runs while `upgrade.lock` is held.
pub fn cleanup_stale_home_upgrade_artifacts(home: &ReachHome) {
    if is_upgrade_active(home) {
        return;
    }
    cleanup_home_upgrade_staging_except(home, &[]);
}

/// Best-effort cleanup inside `<REACH_HOME>/state/upgrade-staging/`, preserving any paths in `keep`.
/// Callers must either hold `upgrade.lock` or verify no upgrade is active.
pub fn cleanup_home_upgrade_staging_except(home: &ReachHome, keep: &[&Path]) {
    let staging = home.upgrade_staging_dir();
    let Ok(meta) = fs::symlink_metadata(&staging) else {
        return;
    };
    if meta.file_type().is_symlink() || !meta.is_dir() {
        return;
    }
    let Ok(entries) = fs::read_dir(&staging) else {
        return;
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if keep.contains(&path.as_path()) {
            continue;
        }
        let Ok(entry_meta) = fs::symlink_metadata(&path) else {
            continue;
        };
        if entry_meta.file_type().is_symlink() || entry_meta.is_file() {
            let _ = fs::remove_file(&path);
        } else if entry_meta.is_dir() {
            let _ = fs::remove_dir_all(&path);
        }
    }
    if keep.is_empty() {
        let _ = fs::remove_dir(&staging);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn upgrade_status_roundtrip_and_transitions() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().to_path_buf());
        assert_eq!(read_upgrade_status(&home), None);

        let mut rec = UpgradeStatusRecord::new(
            UpgradeOperation::Upgrade,
            UpgradePhase::Preparing,
            "0.4.6",
            Some("v0.4.7".to_owned()),
            true,
            Some("github:Teens-in-Times/reach-mcp@v0.4.7".to_owned()),
        );
        assert!(rec.phase.is_in_progress());
        assert!(!rec.phase.is_terminal());
        assert_eq!(rec.finished_at_unix, None);

        write_upgrade_status(&home, &rec).expect("write preparing");
        assert_eq!(read_upgrade_status(&home), Some(rec.clone()));

        rec.transition(UpgradePhase::Succeeded, None, Some(3));
        assert!(rec.phase.is_terminal());
        assert!(!rec.phase.is_in_progress());
        assert!(rec.finished_at_unix.is_some());
        assert_eq!(rec.files_backed_up, 3);
        write_upgrade_status(&home, &rec).expect("write succeeded");
        assert_eq!(read_upgrade_status(&home), Some(rec));
    }

    #[test]
    fn read_upgrade_status_and_rollback_meta_reject_corrupt_oversized_or_wrong_schema() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().to_path_buf());
        fs::create_dir_all(home.state_dir()).expect("mkdir state");

        fs::write(
            home.upgrade_status_file(),
            vec![b' '; (MAX_UPGRADE_STATUS_BYTES as usize) + 128],
        )
        .expect("write oversized");
        assert_eq!(read_upgrade_status(&home), None);

        // Corrupt JSON produces structured error in parser and returns None from reader with warning.
        fs::write(home.upgrade_status_file(), b"{broken-json").expect("write corrupt");
        assert!(parse_upgrade_status_bytes(b"{broken-json", &home.upgrade_status_file()).is_err());
        assert_eq!(read_upgrade_status(&home), None);

        let mut bad_schema = UpgradeStatusRecord::new(
            UpgradeOperation::Upgrade,
            UpgradePhase::Succeeded,
            "0.4.6",
            None,
            true,
            None,
        );
        bad_schema.schema_version = 99;
        fs::write(
            home.upgrade_status_file(),
            serde_json::to_vec(&bad_schema).expect("json"),
        )
        .expect("write bad schema");
        assert_eq!(read_upgrade_status(&home), None);

        let rb_dir = tmp.path().join(ROLLBACK_DIR_NAME);
        fs::create_dir_all(&rb_dir).expect("mkdir rb");
        let rb_meta = rb_dir.join(ROLLBACK_META_FILE);
        fs::write(&rb_meta, b"{corrupt-rollback").expect("write corrupt rb");
        assert!(parse_rollback_metadata_bytes(b"{corrupt-rollback", &rb_meta).is_err());
        assert_eq!(read_rollback_metadata(tmp.path()), None);
    }

    #[cfg(unix)]
    #[test]
    fn upgrade_status_rejects_symlinks_on_read_and_write() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().to_path_buf());
        fs::create_dir_all(home.state_dir()).expect("mkdir state");
        let target = tmp.path().join("outside.json");
        let rec = UpgradeStatusRecord::new(
            UpgradeOperation::Upgrade,
            UpgradePhase::Succeeded,
            "0.4.6",
            None,
            true,
            None,
        );
        fs::write(&target, serde_json::to_vec(&rec).expect("json")).expect("write target");
        std::os::unix::fs::symlink(&target, home.upgrade_status_file()).expect("symlink");

        assert_eq!(read_upgrade_status(&home), None);
        assert!(write_upgrade_status(&home, &rec).is_err());
    }

    #[test]
    fn rollback_metadata_defaults_core_only_false_for_legacy_slots() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let rollback_dir = tmp.path().join(ROLLBACK_DIR_NAME);
        fs::create_dir_all(&rollback_dir).expect("mkdir rollback");
        fs::write(
            rollback_dir.join(ROLLBACK_META_FILE),
            r#"{"from_version":"0.4.5","to_version":"v0.4.6","timestamp_unix":1700000000,"files":["reach","reach-connect"]}"#,
        )
        .expect("write legacy meta");

        // Ghost slot without backed-up payload files must be rejected.
        assert_eq!(read_rollback_slot_summary(tmp.path()), None);

        fs::write(rollback_dir.join("reach"), b"old-reach").expect("write reach backup");
        fs::write(rollback_dir.join("reach-connect"), b"old-connect")
            .expect("write connect backup");

        let summary = read_rollback_slot_summary(tmp.path()).expect("read summary");
        assert_eq!(summary.from_version, "0.4.5");
        assert_eq!(summary.to_version, "v0.4.6");
        assert!(!summary.core_only);
        assert_eq!(summary.file_count, 2);
    }

    #[test]
    fn upgrade_lock_prevents_concurrent_upgrades_and_guards_staging_cleanup() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().to_path_buf());
        fs::create_dir_all(home.upgrade_staging_dir()).expect("mkdir staging");
        let stale = home.upgrade_staging_dir().join("old-archive.zip");
        fs::write(&stale, b"data").expect("write stale");

        assert!(!is_upgrade_active(&home));
        let lock = try_acquire_upgrade_lock(&home).expect("acquire lock");
        assert!(is_upgrade_active(&home));
        assert!(try_acquire_upgrade_lock(&home).is_err());

        // Cleanup must not delete staging files while lock is held.
        cleanup_stale_home_upgrade_artifacts(&home);
        assert!(stale.is_file());

        drop(lock);
        assert!(!is_upgrade_active(&home));
        cleanup_stale_home_upgrade_artifacts(&home);
        assert!(!stale.exists());
    }

    #[test]
    fn validators_and_error_sanitizer_handle_edge_cases() {
        assert!(validate_github_repo("Teens-in-Times/reach-mcp").is_ok());
        assert!(validate_github_repo("../evil").is_err());
        assert!(validate_github_repo("owner/repo/extra").is_err());

        assert!(validate_release_tag("v0.4.7").is_ok());
        assert!(validate_release_tag("0.4.7-rc.1+build").is_ok());
        assert!(validate_release_tag("-v0.4.7").is_err());
        assert!(validate_release_tag("v0.4..7").is_err());

        let upper = "A".repeat(64);
        assert_eq!(validate_sha256_hex(&upper).expect("hex"), "a".repeat(64));
        assert!(validate_sha256_hex("not-hex").is_err());

        let err = anyhow::anyhow!("line1\n\tline2   line3");
        assert_eq!(sanitize_error_summary(&err), "line1 line2 line3");

        let ansi_err = anyhow::anyhow!("\x1b[31mred-fail\x1b[0m \x1b]0;title\x07\u{202E}clean");
        assert_eq!(sanitize_error_summary(&ansi_err), "red-fail clean");

        let tmp = tempfile::tempdir().expect("tempdir");
        let dir_meta = fs::symlink_metadata(tmp.path()).expect("dir meta");
        assert!(is_meta_dir_non_symlink(&dir_meta));
        let file_path = tmp.path().join("f.txt");
        fs::write(&file_path, b"x").expect("write");
        let file_meta = fs::symlink_metadata(&file_path).expect("file meta");
        assert!(!is_meta_dir_non_symlink(&file_meta));
    }
}
