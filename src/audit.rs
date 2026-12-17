use crate::auth::Principal;
use anyhow::Result;
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, SyncSender, TrySendError},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

/// No commands, paths, arguments, file contents or secrets are recorded.
/// The log is rotated by size, keeping exactly one previous generation.
const ROTATE_BYTES: u64 = 5 * 1024 * 1024;
const AUDIT_CHANNEL_CAPACITY: usize = 1024;

#[derive(Serialize)]
struct EventRow<'a> {
    at: u64,
    principal: &'static str,
    action: &'a str,
    target: &'a str,
}
#[derive(Serialize)]
struct CallRow<'a> {
    at: u64,
    principal: &'a str,
    credential_id: &'a str,
    tool: &'a str,
    ok: bool,
    duration_ms: u128,
}

enum AuditMsg {
    Line(Vec<u8>),
    Flush(SyncSender<()>),
}

const ROTATE_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const DROP_WARN_INTERVAL: Duration = Duration::from_secs(10);

struct Writer {
    path: PathBuf,
    file: Option<BufWriter<File>>,
    bytes: u64,
    limit: u64,
    rotate_backoff_until: Option<Instant>,
}

impl Writer {
    fn reopen_append(&mut self) -> Result<()> {
        let file = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)?;
        self.bytes = file.metadata()?.len();
        self.file = Some(BufWriter::with_capacity(16 * 1024, file));
        Ok(())
    }

    fn write_line(&mut self, line: &[u8]) -> Result<()> {
        let now = Instant::now();
        let should_rotate = self.file.is_some()
            && self.bytes > 0
            && self.bytes.saturating_add(line.len() as u64) > self.limit
            && self.rotate_backoff_until.is_none_or(|until| now >= until);

        if should_rotate {
            // Windows cannot rename a file that is still open: flush, close, archive, reopen.
            if let Some(mut old) = self.file.take() {
                if let Err(e) = old.flush() {
                    eprintln!("Audit pre-rotation flush failed: {e}");
                    self.rotate_backoff_until = Some(now + ROTATE_RETRY_BACKOFF);
                    self.file = Some(old);
                } else {
                    drop(old);
                    let rotated = self.path.with_extension("jsonl.1");
                    let backup = self.path.with_extension("jsonl.1.bak");
                    let had_backup = if rotated.exists() {
                        let _ = std::fs::remove_file(&backup);
                        std::fs::rename(&rotated, &backup).is_ok()
                    } else {
                        false
                    };
                    if let Err(e) = std::fs::rename(&self.path, &rotated) {
                        if had_backup {
                            let _ = std::fs::rename(&backup, &rotated);
                        }
                        eprintln!("Audit rotation failed: {e}");
                        self.rotate_backoff_until = Some(now + ROTATE_RETRY_BACKOFF);
                    } else {
                        if had_backup {
                            let _ = std::fs::remove_file(&backup);
                        }
                        self.rotate_backoff_until = None;
                    }
                    // Always reopen in append mode so the current record is not dropped.
                    self.reopen_append()?;
                }
            }
        } else if self.file.is_none() {
            self.reopen_append()?;
        }

        let file = self.file.as_mut().expect("audit file");
        file.write_all(line)?;
        self.bytes = self.bytes.saturating_add(line.len() as u64);
        Ok(())
    }

    fn flush(&mut self) {
        if let Some(f) = self.file.as_mut()
            && let Err(e) = f.flush()
        {
            eprintln!("Audit flush failed: {e}");
        }
    }
}

pub struct Audit {
    tx: Mutex<Option<SyncSender<AuditMsg>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    dropped: AtomicU64,
    last_drop_warn: Mutex<Option<Instant>>,
}

impl Audit {
    pub fn open(state: &Path) -> Result<Self> {
        Self::open_with_limit(state, ROTATE_BYTES)
    }
    pub(crate) fn open_with_limit(state: &Path, limit: u64) -> Result<Self> {
        std::fs::create_dir_all(state)?;
        let path = state.join("audit.jsonl");
        let file = OpenOptions::new().create(true).append(true).open(&path)?;
        let bytes = file.metadata()?.len();
        let mut writer = Writer {
            path,
            file: Some(BufWriter::with_capacity(16 * 1024, file)),
            bytes,
            limit,
            rotate_backoff_until: None,
        };
        let (tx, rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_CHANNEL_CAPACITY);
        let worker = std::thread::Builder::new()
            .name("reach-audit".into())
            .spawn(move || {
                while let Ok(first) = rx.recv() {
                    let mut handle_msg = |msg: AuditMsg| match msg {
                        AuditMsg::Line(line) => {
                            if let Err(e) = writer.write_line(&line) {
                                eprintln!("Audit write failed: {e}");
                            }
                        }
                        AuditMsg::Flush(done) => {
                            writer.flush();
                            let _ = done.send(());
                        }
                    };
                    handle_msg(first);
                    while let Ok(next) = rx.try_recv() {
                        handle_msg(next);
                    }
                    writer.flush();
                }
                writer.flush();
            })?;
        Ok(Self {
            tx: Mutex::new(Some(tx)),
            worker: Mutex::new(Some(worker)),
            dropped: AtomicU64::new(0),
            last_drop_warn: Mutex::new(None),
        })
    }
    pub fn event(&self, action: &str, target: &str) -> Result<()> {
        let mut buf = Vec::with_capacity(192);
        serde_json::to_writer(
            &mut buf,
            &EventRow {
                at: crate::auth::now(),
                principal: "local-admin",
                action,
                target,
            },
        )?;
        buf.push(b'\n');
        self.enqueue(buf)
    }
    fn format_call_row(p: &Principal, tool: &str, started: Instant, ok: bool) -> Result<Vec<u8>> {
        let mut buf = Vec::with_capacity(192);
        serde_json::to_writer(
            &mut buf,
            &CallRow {
                at: crate::auth::now(),
                principal: &p.id,
                credential_id: &p.credential_id,
                tool,
                ok,
                duration_ms: started.elapsed().as_millis(),
            },
        )?;
        buf.push(b'\n');
        Ok(buf)
    }
    pub fn record(&self, p: &Principal, tool: &str, started: Instant, ok: bool) -> Result<()> {
        let buf = Self::format_call_row(p, tool, started, ok)?;
        self.enqueue(buf)
    }
    /// Non-blocking audit enqueue for async Tokio worker threads. Never blocks the runtime;
    /// increments a drop counter and emits a rate-limited stderr warning if the queue is full.
    pub fn try_record(&self, p: &Principal, tool: &str, started: Instant, ok: bool) {
        let Ok(buf) = Self::format_call_row(p, tool, started, ok) else {
            return;
        };
        let sender = self.tx.lock().expect("audit tx").clone();
        let Some(tx) = sender else {
            return;
        };
        match tx.try_send(AuditMsg::Line(buf)) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) => {
                let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                let now = Instant::now();
                let mut last = self.last_drop_warn.lock().expect("audit drop warn");
                if last.is_none_or(|t| now.duration_since(t) >= DROP_WARN_INTERVAL) {
                    *last = Some(now);
                    eprintln!("Audit queue full; dropped {total} audit record(s)");
                }
            }
            Err(TrySendError::Disconnected(_)) => {}
        }
    }
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    fn enqueue(&self, line: Vec<u8>) -> Result<()> {
        let sender = self.tx.lock().expect("audit tx").clone();
        let Some(tx) = sender else {
            return Ok(());
        };
        tx.send(AuditMsg::Line(line))
            .map_err(|_| anyhow::anyhow!("audit writer stopped"))
    }
    /// Wait until all previously enqueued audit entries are flushed to disk.
    pub fn flush(&self) {
        let sender = self.tx.lock().expect("audit tx").clone();
        if let Some(tx) = sender {
            let (done_tx, done_rx) = mpsc::sync_channel(1);
            if tx.send(AuditMsg::Flush(done_tx)).is_ok() {
                let _ = done_rx.recv();
            }
        }
    }
}

impl Drop for Audit {
    fn drop(&mut self) {
        if let Ok(mut tx) = self.tx.lock() {
            tx.take();
        }
        if let Ok(mut worker) = self.worker.lock()
            && let Some(h) = worker.take()
        {
            let _ = h.join();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn indices(text: &str) -> Vec<u32> {
        text.lines()
            .map(|line| {
                let row: serde_json::Value = serde_json::from_str(line).unwrap();
                assert!(row["at"].is_u64());
                row["target"]
                    .as_str()
                    .unwrap()
                    .split('_')
                    .next()
                    .unwrap()
                    .parse()
                    .unwrap()
            })
            .collect()
    }
    #[test]
    fn audit_rotates_by_size_and_keeps_one_generation() {
        let d = tempfile::tempdir().unwrap();
        let audit = Audit::open_with_limit(d.path(), 2000).unwrap();
        for i in 0..40 {
            audit
                .event("test", &format!("{i:02}_{}", "x".repeat(120)))
                .unwrap();
        }
        audit.flush();
        let rotated = std::fs::read_to_string(d.path().join("audit.jsonl.1")).unwrap();
        let current = std::fs::read_to_string(d.path().join("audit.jsonl")).unwrap();
        assert!(!rotated.is_empty() && !current.is_empty());
        // Rotation discards history by design: both generations hold bounded data and
        // the archived generation is strictly older than the live one.
        let count = rotated.lines().count() + current.lines().count();
        assert!(count <= 21, "unexpected retained line count: {count}");
        assert!(rotated.lines().count() >= 8);
        assert!(
            indices(&rotated).iter().max() < indices(&current).iter().min(),
            "archived generation must be older than the live one"
        );
        // Writing past more rotations replaces the previous generation, never grows.
        for i in 40..80 {
            audit
                .event("test", &format!("{i:02}_{}", "x".repeat(120)))
                .unwrap();
        }
        audit.flush();
        let after = std::fs::read_to_string(d.path().join("audit.jsonl.1"))
            .unwrap()
            .lines()
            .count()
            + std::fs::read_to_string(d.path().join("audit.jsonl"))
                .unwrap()
                .lines()
                .count();
        assert!(after <= 21, "rotation accumulated history: {after}");
        assert!(!std::path::Path::new(d.path().join("audit.jsonl.2").as_os_str()).exists());
    }
}
