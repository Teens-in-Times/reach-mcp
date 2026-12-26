//! Journal storage facade.
//!
//! Submodules:
//! - `io`: buffered streaming manifest writer, manifest loading, and journal metadata/usage queries.
//! - `prepare`: zero-copy flat manifest preparation and directory-backed fallback.
//! - `publish`: atomic manifest publication, cleanup guards, and OS-specific hard-link/rename durability.
//! - `cleanup`: non-symlink journal removal and orphan/temp-file sweeping.

mod cleanup;
mod io;
mod prepare;
mod publish;

#[cfg(test)]
pub(super) use self::prepare::prepare;
pub(super) use self::prepare::prepare_inner;
pub use cleanup::remove;
pub(crate) use cleanup::sweep_orphans;
pub(crate) use io::{disk_usage_for, exists, is_reverted, mark_reverted};
pub(super) use io::{encode_json_line, load};
pub(super) use publish::persist_manifest_dir;

use crate::{changes::Receipt, types::Version};
use serde::{Deserialize, Serialize};
use std::{
    fs::File,
    path::{Path, PathBuf},
};
use uuid::Uuid;

pub(super) const INLINE_BEFORE_FILE_LIMIT: usize = 256 * 1024;
pub(super) const INLINE_BEFORE_TOTAL_LIMIT: usize = 512 * 1024;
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

pub(super) type HashPair = (Option<String>, Option<String>);

pub(super) fn flat_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(format!("{id}.json"))
}

pub(super) fn manifest_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(id.to_string()).join("manifest.json")
}

pub(super) fn reverted_path(root: &Path, id: Uuid) -> PathBuf {
    root.join(format!("{id}.reverted"))
}
