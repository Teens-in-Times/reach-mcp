use crate::auth::Principal;
use anyhow::Result;
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Mutex,
        mpsc::{self, SyncSender},
    },
    thread::JoinHandle,
    time::Instant,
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

struct Writer {
    path: PathBuf,
    file: Option<BufWriter<File>>,
    bytes: u64,
    limit: u64,
}

impl Writer {
    fn write_line(&mut self, line: &[u8]) -> Result<()> {
        if self.file.is_none() || self.bytes + line.len() as u64 > self.limit {
            // Windows cannot rename a file that is still open: flush, close, archive, reopen.
            if let Some(mut old) = self.file.take() {
                let _ = old.flush();
                drop(old);
                let rotated = self.path.with_extension("jsonl.1");
                if rotated.exists() {
                    std::fs::remove_file(&rotated)?;
                }
                std::fs::rename(&self.path, &rotated)?;
            }
            let file = OpenOptions::new()
                .create(true)
                .append(true)
                .open(&self.path)?;
            self.bytes = file.metadata()?.len();
            self.file = Some(BufWriter::with_capacity(16 * 1024, file));
        }
        let file = self.file.as_mut().expect("audit file");
        file.write_all(line)?;
        self.bytes += line.len() as u64;
        Ok(())
    }

    fn flush(&mut self) {
        if let Some(f) = self.file.as_mut() {
            let _ = f.flush();
        }
    }
}

pub struct Audit {
    tx: Mutex<Option<SyncSender<AuditMsg>>>,
    worker: Mutex<Option<JoinHandle<()>>>,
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
    pub fn record(&self, p: &Principal, tool: &str, started: Instant, ok: bool) -> Result<()> {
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
        self.enqueue(buf)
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
