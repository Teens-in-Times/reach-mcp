use super::{
    Entry, HashPair, INLINE_BEFORE_FILE_LIMIT, INLINE_BEFORE_TOTAL_LIMIT, MAX_MANIFEST_BYTES,
    Manifest, Phase, PreparedJournal, flat_path,
    io::{StreamWrite, write_json_line_capped},
    publish::{CleanupGuard, persist_manifest_dir, publish_flat_manifest},
};
use crate::util::hash;
use crate::{
    changes::{self, Change},
    error::Result,
    types::{Durability, Version},
};
use serde::Serialize;
#[cfg(not(windows))]
use std::fs::File;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};
use uuid::Uuid;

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
    dir_guard.0 = None;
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
