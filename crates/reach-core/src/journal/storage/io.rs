use super::{
    FinishDelta, MAX_MANIFEST_BYTES, Manifest, Phase, flat_path, manifest_path, reverted_path,
};
use crate::error::{Code, Failure, Result};
use serde::Serialize;
use std::{
    fs::{self, File},
    io::{BufWriter, Read, Write},
    path::Path,
};
use uuid::Uuid;

/// Outcome of streaming a newline-delimited JSON manifest under a strict byte ceiling.
pub(super) enum StreamWrite {
    Ok(u64),
    LimitExceeded,
}

/// Encapsulates buffered, byte-capped streaming JSON serialization directly to a file handle.
pub(super) struct ManifestWriter<'a> {
    inner: BufWriter<&'a mut File>,
    written: usize,
    limit: usize,
    exceeded: bool,
}

impl<'a> ManifestWriter<'a> {
    pub(super) fn new(file: &'a mut File, limit: usize) -> Self {
        Self {
            inner: BufWriter::new(file),
            written: 0,
            limit,
            exceeded: false,
        }
    }

    pub(super) fn write_json_line(mut self, value: &impl Serialize) -> Result<StreamWrite> {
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

pub(super) fn write_json_line_capped(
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
    let mut tmp_guard = super::publish::CleanupGuard(Some(tmp.clone()));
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
