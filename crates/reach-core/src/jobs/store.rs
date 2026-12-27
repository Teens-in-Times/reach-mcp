//! Durable NDJSON task ledger persistence and crash recovery.
use super::{
    record::{Phase, Record, RecordDelta, now},
    registry::Jobs,
};
use crate::{
    changes,
    error::{Code, Failure, Result},
    types::Durability,
};
use std::{
    fmt::Display,
    fs::{self, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
};

const RECOVERY_HINT: &str = "Use a separate state namespace or repair the damaged record; tasks are never silently replayed.";

fn corrupt_record_err(path: &Path, e: impl Display) -> Failure {
    Failure::new(
        Code::InvalidState,
        format!("Cannot recover task {}: {e}", path.display()),
        RECOVERY_HINT,
    )
}

pub(crate) fn load_record(path: &Path) -> Result<Record> {
    let bytes = fs::read(path)?;
    let raw_lines: Vec<&[u8]> = bytes
        .split(|&b| b == b'\n')
        .map(|l| l.trim_ascii())
        .filter(|l| !l.is_empty())
        .collect();
    let Some((&first_bytes, rest)) = raw_lines.split_first() else {
        return Err(Failure::new(
            Code::InvalidState,
            format!("Cannot recover empty task {}", path.display()),
            RECOVERY_HINT,
        ));
    };
    let first = std::str::from_utf8(first_bytes).map_err(|e| corrupt_record_err(path, e))?;
    let mut record: Record =
        serde_json::from_str(first).map_err(|e| corrupt_record_err(path, e))?;
    for (idx, line_bytes) in rest.iter().enumerate() {
        let is_last = idx + 1 == rest.len();
        let line = match std::str::from_utf8(line_bytes) {
            Ok(s) => s,
            Err(_) if is_last => {
                // Ignore a truncated trailing UTF-8 sequence from an abrupt crash.
                break;
            }
            Err(e) => return Err(corrupt_record_err(path, e)),
        };
        match serde_json::from_str::<RecordDelta>(line) {
            Ok(delta) => {
                record.phase = delta.phase;
                record.finished_ms = delta.finished_ms;
                if delta.finished_seq != 0 {
                    record.finished_seq = delta.finished_seq;
                }
            }
            Err(_) if is_last => {
                // Ignore a truncated trailing delta line from an abrupt crash.
                break;
            }
            Err(e) => return Err(corrupt_record_err(path, e)),
        }
    }
    Ok(record)
}

pub(super) fn load_validated_record(
    path: &Path,
    root: &Path,
    durability: Durability,
) -> Result<Record> {
    if fs::metadata(path)?.len() > 2 * 1024 * 1024 {
        return Err(Failure::new(
            Code::InvalidState,
            "Oversized task record",
            "Inspect state storage before starting.",
        ));
    }
    let mut record = load_record(path)?;
    if record.version != 3 {
        return Err(Failure::new(
            Code::InvalidState,
            "Unsupported task storage version",
            "Use the matching executor or a fresh state directory.",
        ));
    }
    if !record.phase.is_terminal() {
        record.phase = Phase::Interrupted {
            error: Failure::new(
                Code::Interrupted,
                "Executor stopped before a durable outcome was recorded",
                "Inspect logs and Recover before deciding whether to retry; this operation will not replay.",
            ),
        };
        record.finished_ms = Some(now());
        persist_rewrite(root, &record, durability)?;
    }
    Ok(record)
}

pub(super) fn persist_rewrite(root: &Path, r: &Record, durability: Durability) -> Result<()> {
    let strict = durability.is_strict();
    let mut bytes = serde_json::to_vec(r)
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
    bytes.push(b'\n');
    let (tmp, mut f) = changes::create_temp_file(root)?;
    let write_res = f
        .write_all(&bytes)
        .and_then(|()| if strict { f.sync_all() } else { Ok(()) });
    drop(f);
    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e.into());
    }
    let target = root.join(format!("{}.json", r.task_id));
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
        fs::File::open(root)?.sync_all()?;
    }
    Ok(())
}

impl Jobs {
    pub(super) fn persist_new(&self, r: &Record) -> Result<()> {
        if self.durability.is_strict() {
            return persist_rewrite(&self.root, r, self.durability);
        }
        let mut bytes = serde_json::to_vec(r)
            .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
        bytes.push(b'\n');
        struct TempCleanup(Option<PathBuf>);
        impl Drop for TempCleanup {
            fn drop(&mut self) {
                if let Some(p) = self.0.take() {
                    let _ = fs::remove_file(p);
                }
            }
        }
        let (tmp, mut f) = changes::create_temp_file(&self.root)?;
        let mut guard = TempCleanup(Some(tmp.clone()));
        let write_res = f.write_all(&bytes);
        drop(f);
        write_res?;
        let target = self.root.join(format!("{}.json", r.task_id));
        fs::rename(&tmp, &target)?;
        guard.0 = None;
        Ok(())
    }

    pub(super) fn persist_delta(
        &self,
        r: &Record,
        needs_rewrite: &std::sync::atomic::AtomicBool,
    ) -> Result<()> {
        use std::sync::atomic::Ordering;
        if self.durability.is_strict() || needs_rewrite.load(Ordering::Acquire) {
            let res = persist_rewrite(&self.root, r, self.durability);
            if res.is_ok() {
                needs_rewrite.store(false, Ordering::Release);
            }
            return res;
        }
        let mut bytes = serde_json::to_vec(&RecordDelta {
            phase: r.phase.clone(),
            finished_ms: r.finished_ms,
            finished_seq: r.finished_seq,
        })
        .map_err(|e| Failure::new(Code::Internal, e.to_string(), "Inspect task storage."))?;
        bytes.push(b'\n');
        let target = self.root.join(format!("{}.json", r.task_id));
        let mut f = OpenOptions::new().append(true).open(&target)?;
        let prev_len = f.metadata()?.len();
        if let Err(e) = f.write_all(&bytes) {
            if f.set_len(prev_len).is_err() {
                needs_rewrite.store(true, Ordering::Release);
            }
            return Err(e.into());
        }
        Ok(())
    }
}
