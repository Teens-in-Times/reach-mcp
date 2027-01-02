pub(crate) mod friction_filter;
pub(crate) mod telemetry;
pub mod telemetry_db;
pub(crate) mod telemetry_persist;
pub mod telemetry_query;
pub mod telemetry_v2;

pub(crate) use telemetry::Telemetry;

use crate::auth::Principal;
use anyhow::Result;
use serde::Serialize;
use std::{
    fs::File,
    io::{BufWriter, Write},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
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
    ResetTelemetry(SyncSender<()>),
    Shutdown,
}

const ROTATE_RETRY_BACKOFF: Duration = Duration::from_secs(5);
const DROP_WARN_INTERVAL: Duration = Duration::from_secs(10);

fn encode_jsonl_row<T: Serialize>(row: &T) -> Result<Vec<u8>> {
    let mut buf = Vec::with_capacity(192);
    serde_json::to_writer(&mut buf, row)?;
    buf.push(b'\n');
    Ok(buf)
}

struct Writer {
    path: PathBuf,
    file: Option<BufWriter<File>>,
    bytes: u64,
    limit: u64,
    rotate_backoff_until: Option<Instant>,
}

impl Writer {
    fn open(path: PathBuf, limit: u64) -> Result<Self> {
        let rotated = path.with_extension("jsonl.1");
        let backup = path.with_extension("jsonl.1.bak");
        if !rotated.exists() && backup.exists() {
            let _ = std::fs::rename(&backup, &rotated);
        } else if backup.exists() {
            let _ = std::fs::remove_file(&backup);
        }
        let mut writer = Self {
            path,
            file: None,
            bytes: 0,
            limit,
            rotate_backoff_until: None,
        };
        writer.reopen_append()?;
        Ok(writer)
    }

    fn reopen_append(&mut self) -> Result<()> {
        let file = crate::auth::open_append_private_file(&self.path)?;
        self.bytes = file.metadata()?.len();
        self.file = Some(BufWriter::with_capacity(16 * 1024, file));
        Ok(())
    }

    fn rotate(&mut self, now: Instant) -> Result<()> {
        // Windows cannot rename a file that is still open: flush, close, archive, reopen.
        let Some(mut old) = self.file.take() else {
            return Ok(());
        };
        if let Err(e) = old.flush() {
            eprintln!("Audit pre-rotation flush failed: {e}");
            self.rotate_backoff_until = Some(now + ROTATE_RETRY_BACKOFF);
            self.file = Some(old);
            return Ok(());
        }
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
        if let Err(e) = self.reopen_append() {
            self.rotate_backoff_until = Some(now + ROTATE_RETRY_BACKOFF);
            return Err(e);
        }
        Ok(())
    }

    fn write_line(&mut self, line: &[u8]) -> Result<()> {
        let now = Instant::now();
        let should_rotate = self.file.is_some()
            && self.bytes > 0
            && self.bytes.saturating_add(line.len() as u64) > self.limit
            && self.rotate_backoff_until.is_none_or(|until| now >= until);

        if should_rotate {
            self.rotate(now)?;
        } else if self.file.is_none() {
            self.reopen_append()?;
        }

        let Some(file) = self.file.as_mut() else {
            anyhow::bail!("audit writer file handle unavailable");
        };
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
    /// Lock-free `SyncSender` (`Sync` in std since Rust 1.72; zero mutex on hot `try_record` / `record`).
    tx: SyncSender<AuditMsg>,
    worker: Mutex<Option<JoinHandle<()>>>,
    dropped: AtomicU64,
    epoch: Instant,
    /// `0` = never warned; `>= 1` = `epoch.elapsed().as_millis() + 1` of last rate-limited drop warning.
    last_drop_warn_ms: AtomicU64,
    telemetry: Arc<Telemetry>,
    telemetry_db: Arc<telemetry_db::TelemetryDb>,
    session_ledger: Arc<telemetry_v2::SessionLedger>,
    telemetry_mode: crate::types::TelemetryMode,
    reset_marker_path: PathBuf,
}

impl Audit {
    pub fn open(state: &Path) -> Result<Self> {
        let mode =
            crate::types::resolve_effective_telemetry_mode(crate::types::TelemetryMode::Local);
        Self::open_with_telemetry_mode(state, mode)
    }

    pub fn open_with_telemetry_mode(
        state: &Path,
        telemetry_mode: crate::types::TelemetryMode,
    ) -> Result<Self> {
        Self::open_with_full_options(
            state,
            ROTATE_BYTES,
            telemetry_persist::DEFAULT_TELEMETRY_FLUSH_INTERVAL,
            telemetry_mode,
            telemetry_db::RetentionLimits::default(),
        )
    }

    #[cfg(test)]
    pub(crate) fn open_with_limit(state: &Path, limit: u64) -> Result<Self> {
        Self::open_with_options(
            state,
            limit,
            telemetry_persist::DEFAULT_TELEMETRY_FLUSH_INTERVAL,
        )
    }

    #[cfg(test)]
    pub(crate) fn open_with_options(
        state: &Path,
        limit: u64,
        telemetry_flush_interval: Duration,
    ) -> Result<Self> {
        let mode =
            crate::types::resolve_effective_telemetry_mode(crate::types::TelemetryMode::Local);
        Self::open_with_full_options(
            state,
            limit,
            telemetry_flush_interval,
            mode,
            telemetry_db::RetentionLimits::default(),
        )
    }

    pub(crate) fn open_with_full_options(
        state: &Path,
        limit: u64,
        telemetry_flush_interval: Duration,
        configured_mode: crate::types::TelemetryMode,
        retention_limits: telemetry_db::RetentionLimits,
    ) -> Result<Self> {
        let effective_mode = crate::types::resolve_effective_telemetry_mode(configured_mode);
        crate::auth::ensure_private_dir(state)?;
        let reset_marker_path = state.join("telemetry.reset");
        if reset_marker_path.exists() {
            let _ = std::fs::remove_file(&reset_marker_path);
        }
        let mut writer = Writer::open(state.join("audit.jsonl"), limit)?;
        let telemetry_path = state.join("telemetry.json");
        let telemetry = Arc::new(if effective_mode.is_enabled() {
            telemetry_persist::load_or_new(&telemetry_path)
        } else {
            Telemetry::new()
        });
        let telemetry_db = Arc::new(telemetry_db::TelemetryDb::open(
            state.join("telemetry.db"),
            effective_mode,
            telemetry.reset_epoch_arc(),
            retention_limits,
        ));
        let session_ledger = Arc::new(telemetry_v2::SessionLedger::new());
        let persist_json = effective_mode.is_enabled();
        let telemetry_for_worker = Arc::clone(&telemetry);
        let flush_period = telemetry_flush_interval.max(Duration::from_millis(5));
        let (tx, rx) = mpsc::sync_channel::<AuditMsg>(AUDIT_CHANNEL_CAPACITY);
        let worker = std::thread::Builder::new()
            .name("reach-audit".into())
            .spawn(move || {
                let mut stop = false;
                let mut last_tel_flush = Instant::now();
                while !stop {
                    let wait = flush_period.saturating_sub(last_tel_flush.elapsed());
                    match rx.recv_timeout(wait) {
                        Ok(first) => {
                            let mut handle_msg = |msg: AuditMsg| -> bool {
                                match msg {
                                    AuditMsg::Line(line) => {
                                        if let Err(e) = writer.write_line(&line) {
                                            eprintln!("Audit write failed: {e}");
                                        }
                                        false
                                    }
                                    AuditMsg::Flush(done) => {
                                        writer.flush();
                                        if persist_json {
                                            let _ = telemetry_persist::flush_if_dirty(
                                                &telemetry_for_worker,
                                                &telemetry_path,
                                            );
                                        }
                                        last_tel_flush = Instant::now();
                                        let _ = done.send(());
                                        false
                                    }
                                    AuditMsg::ResetTelemetry(done) => {
                                        if persist_json {
                                            let _ = telemetry_persist::write_current_snapshot(
                                                &telemetry_for_worker,
                                                &telemetry_path,
                                            );
                                        } else if telemetry_path.exists() {
                                            let _ = std::fs::remove_file(&telemetry_path);
                                        }
                                        last_tel_flush = Instant::now();
                                        let _ = done.send(());
                                        false
                                    }
                                    AuditMsg::Shutdown => true,
                                }
                            };
                            if handle_msg(first) {
                                stop = true;
                            }
                            while !stop && let Ok(next) = rx.try_recv() {
                                if handle_msg(next) {
                                    stop = true;
                                }
                            }
                            writer.flush();
                            if !stop && persist_json && last_tel_flush.elapsed() >= flush_period {
                                let _ = telemetry_persist::flush_if_dirty(
                                    &telemetry_for_worker,
                                    &telemetry_path,
                                );
                                last_tel_flush = Instant::now();
                            }
                        }
                        Err(mpsc::RecvTimeoutError::Timeout) => {
                            if persist_json {
                                let _ = telemetry_persist::flush_if_dirty(
                                    &telemetry_for_worker,
                                    &telemetry_path,
                                );
                            }
                            last_tel_flush = Instant::now();
                        }
                        Err(mpsc::RecvTimeoutError::Disconnected) => break,
                    }
                }
                writer.flush();
                if persist_json {
                    let _ =
                        telemetry_persist::flush_if_dirty(&telemetry_for_worker, &telemetry_path);
                }
            })?;
        Ok(Self {
            tx,
            worker: Mutex::new(Some(worker)),
            dropped: AtomicU64::new(0),
            epoch: Instant::now(),
            last_drop_warn_ms: AtomicU64::new(0),
            telemetry,
            telemetry_db,
            session_ledger,
            telemetry_mode: effective_mode,
            reset_marker_path,
        })
    }

    pub(crate) fn telemetry(&self) -> &Telemetry {
        &self.telemetry
    }

    pub(crate) fn telemetry_arc(&self) -> Arc<Telemetry> {
        Arc::clone(&self.telemetry)
    }

    pub fn telemetry_db(&self) -> &telemetry_db::TelemetryDb {
        &self.telemetry_db
    }

    pub fn session_ledger(&self) -> &telemetry_v2::SessionLedger {
        &self.session_ledger
    }

    pub fn telemetry_mode(&self) -> crate::types::TelemetryMode {
        self.telemetry_mode
    }
    pub fn event(&self, action: &str, target: &str) -> Result<()> {
        let buf = encode_jsonl_row(&EventRow {
            at: crate::util::now_secs(),
            principal: "local-admin",
            action,
            target,
        })?;
        self.enqueue(buf)
    }
    fn format_call_row(p: &Principal, tool: &str, started: Instant, ok: bool) -> Result<Vec<u8>> {
        encode_jsonl_row(&CallRow {
            at: crate::util::now_secs(),
            principal: &p.id,
            credential_id: &p.credential_id,
            tool,
            ok,
            duration_ms: started.elapsed().as_millis(),
        })
    }
    pub fn record(&self, p: &Principal, tool: &str, started: Instant, ok: bool) -> Result<()> {
        let buf = Self::format_call_row(p, tool, started, ok)?;
        self.enqueue(buf)
    }
    /// Non-blocking, zero-lock audit enqueue for async Tokio worker threads (`LOCK-05`).
    /// Never blocks the runtime; increments an atomic drop counter and emits a CAS-rate-limited
    /// stderr warning if the bounded channel is full.
    pub fn try_record(&self, p: &Principal, tool: &str, started: Instant, ok: bool) {
        let Ok(buf) = Self::format_call_row(p, tool, started, ok) else {
            return;
        };
        match self.tx.try_send(AuditMsg::Line(buf)) {
            Ok(()) => {}
            Err(err) => {
                let total = self.dropped.fetch_add(1, Ordering::Relaxed) + 1;
                let now_ms = (self
                    .epoch
                    .elapsed()
                    .as_millis()
                    .min(u128::from(u64::MAX - 1)) as u64)
                    + 1;
                let prev = self.last_drop_warn_ms.load(Ordering::Relaxed);
                let interval_ms = DROP_WARN_INTERVAL.as_millis() as u64;
                if (prev == 0 || now_ms.saturating_sub(prev) >= interval_ms)
                    && self
                        .last_drop_warn_ms
                        .compare_exchange(prev, now_ms, Ordering::Relaxed, Ordering::Relaxed)
                        .is_ok()
                {
                    match err {
                        TrySendError::Full(_) => {
                            eprintln!("Audit queue full; dropped {total} audit record(s)");
                        }
                        TrySendError::Disconnected(_) => {
                            eprintln!("Audit writer disconnected; dropped {total} audit record(s)");
                        }
                    }
                }
            }
        }
    }
    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }
    fn enqueue(&self, line: Vec<u8>) -> Result<()> {
        self.tx
            .send(AuditMsg::Line(line))
            .map_err(|_| anyhow::anyhow!("audit writer stopped"))
    }
    /// Wait until all previously enqueued audit entries, JSON telemetry, and SQLite WAL batches are flushed.
    pub fn flush(&self) {
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if self.tx.send(AuditMsg::Flush(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
        self.telemetry_db.flush();
    }

    /// Consume an external `telemetry.reset` marker dropped by CLI `reach telemetry clear`
    /// while `reach serve` was online, atomically advancing `reset_epoch` and rotating `SessionLedger`.
    /// Returns `true` when an external reset marker was actually consumed and applied.
    pub fn check_and_apply_external_reset(&self) -> bool {
        if self.reset_marker_path.exists() && std::fs::remove_file(&self.reset_marker_path).is_ok()
        {
            self.reset_telemetry();
            return true;
        }
        false
    }

    /// Atomically increment `reset_epoch`, clear in-memory telemetry + session ledger,
    /// wipe `telemetry.db` (propagating SQLite errors), and persist the post-reset `telemetry.json`.
    pub fn try_reset_telemetry(&self) -> Result<()> {
        if self.reset_marker_path.exists() {
            let _ = std::fs::remove_file(&self.reset_marker_path);
        }
        self.telemetry.reset();
        let new_epoch = self.telemetry.reset_epoch();
        self.session_ledger.reset();
        self.telemetry_db.try_reset(new_epoch)?;
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if self.tx.send(AuditMsg::ResetTelemetry(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
        Ok(())
    }

    /// Best-effort synchronous telemetry reset.
    pub fn reset_telemetry(&self) {
        if let Err(err) = self.try_reset_telemetry() {
            eprintln!("Telemetry reset warning: {err}");
        }
    }
}

impl Drop for Audit {
    fn drop(&mut self) {
        let _ = self.tx.send(AuditMsg::Shutdown);
        if let Some(h) = crate::util::lock_or_recover(&self.worker).take() {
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

    #[test]
    fn audit_open_recovers_orphaned_rotation_backup() {
        let d = tempfile::tempdir().unwrap();
        let backup = d.path().join("audit.jsonl.1.bak");
        let rotated = d.path().join("audit.jsonl.1");
        std::fs::write(&backup, "{\"archived\":true}\n").unwrap();
        let audit = Audit::open_with_limit(d.path(), 4096).unwrap();
        audit.event("test", "live").unwrap();
        audit.flush();
        assert!(!backup.exists(), "orphaned .bak should be recovered");
        assert_eq!(
            std::fs::read_to_string(&rotated).unwrap(),
            "{\"archived\":true}\n"
        );
    }
}
