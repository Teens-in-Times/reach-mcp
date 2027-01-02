//! Non-blocking single-writer SQLite WAL storage engine for Telemetry v2 (`<state_dir>/telemetry.db`).
//!
//! Enforces the 4 engineering guardrails from Plan 4.6.2:
//! 1. **0ms hot-path latency**: bounded `try_send` channel (`cap = 2048`, atomic overflow counter) +
//!    dedicated background writer thread committing batches every `500 ms` or `64` records in one
//!    `BEGIN IMMEDIATE ... COMMIT` WAL transaction (0% idle CPU when queue is empty).
//! 2. **Bounded self-maintenance**: rows older than `90` days or exceeding `100,000` events are
//!    aggregated into `telemetry_daily_rollups` (preserving window-computed compound replay savings)
//!    before deletion (`ON DELETE CASCADE`) and `PRAGMA incremental_vacuum`.
//! 3. **Zero-blocking corruption self-heal**: failed `quick_check(1)` or incompatible schema drops
//!    the SQLite handle first (releasing Windows file locks), renames to `telemetry.db.corrupt.<ts>`,
//!    and rebuilds a fresh owner-only DB—degrading to a disabled no-op handle if disk I/O fails.
//! 4. **One-way zero-PII valve**: every `TEXT` column is validated against closed static enums or
//!    3-tier filtered parameter whitelists right before SQL parameter binding.

use super::friction_filter::{classify_unknown_field_key, is_safe_alias_bucket_key};
use super::telemetry_v2::{
    ErrorCategory, ErrorSubkind, TipEmitted, canonical_keys_for_op, is_valid_profile_tag,
    lookup_op_kind, sanitize_outer_tool_name,
};
use crate::{
    operation::OperationKind,
    types::{CodingAgentKind, TelemetryMode},
    util::{lock_or_recover, now_ms},
};
use rusqlite::{Connection, OpenFlags, TransactionBehavior, params};
use std::{
    fs, io,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
        mpsc::{self, RecvTimeoutError, SyncSender, TrySendError},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};

pub const TELEMETRY_DB_SCHEMA_VERSION: i32 = 1;
pub const TELEMETRY_CHANNEL_CAPACITY: usize = 2048;
pub const DEFAULT_BATCH_MAX_ITEMS: usize = 64;
pub const DEFAULT_BATCH_FLUSH_MS: u64 = 500;
pub const DEFAULT_MAX_EVENT_ROWS: usize = 100_000;
pub const DEFAULT_RETENTION_DAYS: u64 = 90;
const MAINTENANCE_INSERT_INTERVAL: usize = 256;
const ARCHIVE_CHUNK_LIMIT: usize = 2_048;

const KNOWN_OUTER_KEY_SET: &[&str] = &[
    "cell_id",
    "code",
    "cwd",
    "id",
    "include_closed",
    "inputs",
    "max_output_tokens",
    "proc_id",
    "session_id",
    "timeout_ms",
    "timeout_s",
    "wait_for",
    "wait_ms",
    "workdir",
    "yield_ms",
    "yield_time_ms",
];

const SCHEMA_V1_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS telemetry_events (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    ts_ms              INTEGER NOT NULL,
    reach_version      TEXT NOT NULL,
    git_sha            TEXT NOT NULL,
    profile_tag        TEXT NOT NULL,
    sess_hash          TEXT NOT NULL,
    turn_idx           INTEGER NOT NULL,
    agent_kind         TEXT NOT NULL,
    outer_tool         TEXT NOT NULL,
    outer_keys_json    TEXT NOT NULL,
    max_tok_req        INTEGER,
    max_tok_eff        INTEGER,
    inner_ops_count    INTEGER NOT NULL,
    seq_motif          TEXT NOT NULL,
    idioms_mask        INTEGER NOT NULL,
    dur_ms             INTEGER NOT NULL,
    raw_bytes          INTEGER NOT NULL,
    out_bytes          INTEGER NOT NULL,
    shell_saved_bytes  INTEGER NOT NULL,
    turns_saved        INTEGER NOT NULL,
    ctx_floor_tokens   INTEGER NOT NULL,
    prior_saved_tok    INTEGER,
    ok                 INTEGER NOT NULL,
    err_cat            TEXT,
    err_sub            TEXT,
    tip_emitted        TEXT,
    recovered_prev     INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_te_ts ON telemetry_events(ts_ms);
CREATE INDEX IF NOT EXISTS idx_te_ver_agent ON telemetry_events(reach_version, agent_kind, ts_ms);
CREATE INDEX IF NOT EXISTS idx_te_err ON telemetry_events(err_cat, err_sub) WHERE ok = 0;
CREATE INDEX IF NOT EXISTS idx_te_sess_turn ON telemetry_events(sess_hash, turn_idx, id);

CREATE TABLE IF NOT EXISTS telemetry_op_calls (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    event_id           INTEGER NOT NULL REFERENCES telemetry_events(id) ON DELETE CASCADE,
    ts_ms              INTEGER NOT NULL,
    reach_version      TEXT NOT NULL,
    agent_kind         TEXT NOT NULL,
    op_name            TEXT NOT NULL,
    call_form          TEXT NOT NULL,
    keys_json          TEXT NOT NULL,
    aliases_json       TEXT,
    unknown_keys_json  TEXT,
    clamps_json        TEXT,
    shell_flavor       TEXT,
    compact_mode       TEXT,
    dur_ms             INTEGER NOT NULL,
    ok                 INTEGER NOT NULL,
    err_cat            TEXT,
    err_sub            TEXT
);
CREATE INDEX IF NOT EXISTS idx_toc_ver_op ON telemetry_op_calls(reach_version, agent_kind, op_name);
CREATE INDEX IF NOT EXISTS idx_toc_event ON telemetry_op_calls(event_id);

CREATE TABLE IF NOT EXISTS telemetry_daily_rollups (
    day_utc               TEXT NOT NULL,
    reach_version         TEXT NOT NULL,
    git_sha               TEXT NOT NULL,
    profile_tag           TEXT NOT NULL,
    agent_kind            TEXT NOT NULL,
    events_total          INTEGER NOT NULL DEFAULT 0,
    events_ok             INTEGER NOT NULL DEFAULT 0,
    recovered_1turn_total INTEGER NOT NULL DEFAULT 0,
    cells_total           INTEGER NOT NULL,
    cells_ok              INTEGER NOT NULL,
    inner_ops_total       INTEGER NOT NULL,
    turns_saved           INTEGER NOT NULL,
    raw_bytes_total       INTEGER NOT NULL,
    out_bytes_total       INTEGER NOT NULL,
    replay_tok_saved      INTEGER NOT NULL,
    PRIMARY KEY (day_utc, reach_version, git_sha, profile_tag, agent_kind)
);
"#;

/// Sanitized inner operation telemetry row (`telemetry_op_calls`).
#[derive(Clone, Debug)]
pub struct TelemetryOpCallInsert {
    pub ts_ms: u64,
    pub op_name: &'static str,
    pub call_form: &'static str,
    pub keys_json: String,
    pub aliases_json: Option<String>,
    pub unknown_keys_json: Option<String>,
    pub clamps_json: Option<String>,
    pub shell_flavor: Option<&'static str>,
    pub compact_mode: Option<&'static str>,
    pub dur_ms: u64,
    pub ok: bool,
    pub err_cat: Option<ErrorCategory>,
    pub err_sub: Option<ErrorSubkind>,
}

/// Sanitized outer MCP invocation telemetry row (`telemetry_events`) + child `op_calls`.
#[derive(Clone, Debug)]
pub struct TelemetryEventInsert {
    pub ts_ms: u64,
    pub reach_version: String,
    pub git_sha: String,
    pub profile_tag: String,
    pub sess_hash: String,
    pub turn_idx: u64,
    pub agent_kind: CodingAgentKind,
    pub outer_tool: &'static str,
    pub outer_keys_json: String,
    pub max_tok_req: Option<u64>,
    pub max_tok_eff: Option<u64>,
    pub inner_ops_count: u64,
    pub seq_motif: String,
    pub idioms_mask: u32,
    pub dur_ms: u64,
    pub raw_bytes: u64,
    pub out_bytes: u64,
    pub shell_saved_bytes: u64,
    pub turns_saved: u64,
    pub ctx_floor_tokens: u64,
    pub prior_saved_tok: Option<u64>,
    pub ok: bool,
    pub err_cat: Option<ErrorCategory>,
    pub err_sub: Option<ErrorSubkind>,
    pub tip_emitted: Option<TipEmitted>,
    pub recovered_prev: bool,
    pub op_calls: Vec<TelemetryOpCallInsert>,
}

#[derive(Clone, Copy, Debug)]
pub(crate) struct RetentionLimits {
    pub max_event_rows: usize,
    pub retention_days: u64,
    pub batch_max_items: usize,
    pub batch_flush_ms: u64,
}

impl Default for RetentionLimits {
    fn default() -> Self {
        Self {
            max_event_rows: DEFAULT_MAX_EVENT_ROWS,
            retention_days: DEFAULT_RETENTION_DAYS,
            batch_max_items: DEFAULT_BATCH_MAX_ITEMS,
            batch_flush_ms: DEFAULT_BATCH_FLUSH_MS,
        }
    }
}

enum DbMsg {
    Record {
        epoch: u64,
        event: Box<TelemetryEventInsert>,
    },
    Flush(SyncSender<()>),
    Maintain(SyncSender<()>),
    Reset {
        new_epoch: u64,
        done: SyncSender<Result<(), String>>,
    },
    Shutdown,
}

/// Thread-safe non-blocking handle to the background Telemetry v2 SQLite writer.
pub struct TelemetryDb {
    mode: TelemetryMode,
    db_path: PathBuf,
    tx: Option<SyncSender<DbMsg>>,
    worker: Mutex<Option<JoinHandle<()>>>,
    dropped: Arc<AtomicU64>,
    reset_epoch: Arc<AtomicU64>,
}

impl TelemetryDb {
    /// Construct a disabled zero-I/O handle (never creates or touches `telemetry.db`).
    pub fn disabled(db_path: PathBuf, reset_epoch: Arc<AtomicU64>) -> Self {
        Self {
            mode: TelemetryMode::Off,
            db_path,
            tx: None,
            worker: Mutex::new(None),
            dropped: Arc::new(AtomicU64::new(0)),
            reset_epoch,
        }
    }

    /// Open `<state_dir>/telemetry.db` when `mode == TelemetryMode::Local`, or return a
    /// zero-disk-touch handle when `mode == TelemetryMode::Off`.
    /// Never fails `reach serve` startup: corrupt DBs are backed up and rebuilt automatically,
    /// and unrecoverable disk errors degrade gracefully to a disabled handle.
    pub(crate) fn open(
        db_path: PathBuf,
        mode: TelemetryMode,
        reset_epoch: Arc<AtomicU64>,
        limits: RetentionLimits,
    ) -> Self {
        if !mode.is_enabled() {
            return Self::disabled(db_path, reset_epoch);
        }
        let conn = match open_with_self_heal(&db_path) {
            Ok(c) => c,
            Err(err) => {
                eprintln!(
                    "Telemetry v2 SQLite unavailable at {} ({err}); continuing without local telemetry DB",
                    db_path.display()
                );
                return Self::disabled(db_path, reset_epoch);
            }
        };

        let initial_epoch = reset_epoch.load(Ordering::Acquire);
        let dropped = Arc::new(AtomicU64::new(0));
        let worker_dropped = Arc::clone(&dropped);
        let worker_db_path = db_path.clone();
        let (tx, rx) = mpsc::sync_channel::<DbMsg>(TELEMETRY_CHANNEL_CAPACITY);
        let spawn_res = std::thread::Builder::new()
            .name("reach-telemetry-db".into())
            .spawn(move || {
                run_db_worker(
                    conn,
                    worker_db_path,
                    rx,
                    initial_epoch,
                    limits,
                    worker_dropped,
                )
            });

        match spawn_res {
            Ok(handle) => Self {
                mode: TelemetryMode::Local,
                db_path,
                tx: Some(tx),
                worker: Mutex::new(Some(handle)),
                dropped,
                reset_epoch,
            },
            Err(err) => {
                eprintln!("Failed to spawn telemetry DB writer thread ({err}); degrading to off");
                Self::disabled(db_path, reset_epoch)
            }
        }
    }

    #[inline]
    pub fn mode(&self) -> TelemetryMode {
        self.mode
    }

    #[inline]
    pub fn is_enabled(&self) -> bool {
        self.tx.is_some()
    }

    #[inline]
    pub fn db_path(&self) -> &Path {
        &self.db_path
    }

    pub fn dropped_count(&self) -> u64 {
        self.dropped.load(Ordering::Relaxed)
    }

    /// Enqueue a sanitized event on the bounded `cap = 2048` channel with `0 ms` blocking.
    pub fn try_record(&self, mut event: TelemetryEventInsert) {
        let Some(ref tx) = self.tx else {
            return;
        };
        enforce_zero_pii_valve(&mut event);
        let epoch = self.reset_epoch.load(Ordering::Acquire);
        match tx.try_send(DbMsg::Record {
            epoch,
            event: Box::new(event),
        }) {
            Ok(()) => {}
            Err(TrySendError::Full(_)) | Err(TrySendError::Disconnected(_)) => {
                self.dropped.fetch_add(1, Ordering::Relaxed);
            }
        }
    }

    /// Synchronously flush all queued telemetry records to SQLite WAL.
    pub fn flush(&self) {
        let Some(ref tx) = self.tx else {
            return;
        };
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if tx.send(DbMsg::Flush(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
    }

    /// Force an immediate retention/rollup pass (used by deterministic archival tests).
    pub fn run_maintenance(&self) {
        let Some(ref tx) = self.tx else {
            return;
        };
        let (done_tx, done_rx) = mpsc::sync_channel(1);
        if tx.send(DbMsg::Maintain(done_tx)).is_ok() {
            let _ = done_rx.recv();
        }
    }

    /// Synchronously discard pre-`new_epoch` queued records and wipe all 3 SQLite tables + WAL,
    /// propagating SQLite lock/I/O failures so Admin reset endpoints never report a false 200 OK.
    pub fn try_reset(&self, new_epoch: u64) -> anyhow::Result<()> {
        self.dropped.store(0, Ordering::Relaxed);
        if let Some(ref tx) = self.tx {
            let (done_tx, done_rx) = mpsc::sync_channel(1);
            if tx
                .send(DbMsg::Reset {
                    new_epoch,
                    done: done_tx,
                })
                .is_ok()
            {
                return match done_rx.recv() {
                    Ok(Ok(())) => Ok(()),
                    Ok(Err(err)) => anyhow::bail!("Failed to reset telemetry.db: {err}"),
                    Err(_) => anyhow::bail!("Telemetry DB worker disconnected during reset"),
                };
            }
        }
        // When disabled, wipe any pre-existing DB on disk without unlinking an active WAL inode.
        clear_sqlite_db_on_disk_with_policy(&self.db_path, false).map(|_| ())
    }

    /// Best-effort synchronous reset wrapper.
    pub fn reset(&self, new_epoch: u64) {
        if let Err(err) = self.try_reset(new_epoch) {
            eprintln!("{err}");
        }
    }
}

impl Drop for TelemetryDb {
    fn drop(&mut self) {
        if let Some(ref tx) = self.tx {
            let _ = tx.send(DbMsg::Shutdown);
        }
        if let Some(h) = lock_or_recover(&self.worker).take() {
            let _ = h.join();
        }
    }
}

// ── Symlink / Reparse & Owner-Only File Hardening ────────────────────────────

pub(crate) fn ensure_not_symlink_or_reparse(path: &Path) -> io::Result<()> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(io::Error::new(
                    io::ErrorKind::InvalidInput,
                    format!("refusing symlink at {}", path.display()),
                ));
            }
            #[cfg(windows)]
            {
                use std::os::windows::fs::MetadataExt;
                const FILE_ATTRIBUTE_REPARSE_POINT: u32 = 0x0400;
                if (meta.file_attributes() & FILE_ATTRIBUTE_REPARSE_POINT) != 0 {
                    return Err(io::Error::new(
                        io::ErrorKind::InvalidInput,
                        format!("refusing reparse point at {}", path.display()),
                    ));
                }
            }
            Ok(())
        }
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

pub(crate) fn sidecar_path(db_path: &Path, suffix: &str) -> PathBuf {
    let mut os = db_path.as_os_str().to_os_string();
    os.push(suffix);
    PathBuf::from(os)
}

fn verify_and_secure_db_paths(db_path: &Path, precreate_main: bool) -> io::Result<()> {
    if let Some(parent) = db_path.parent().filter(|p| !p.as_os_str().is_empty()) {
        crate::auth::ensure_private_dir(parent)?;
    }
    ensure_not_symlink_or_reparse(db_path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        ensure_not_symlink_or_reparse(&sidecar_path(db_path, suffix))?;
    }
    if precreate_main {
        let f = crate::auth::open_append_private_file(db_path)?;
        drop(f);
    }
    Ok(())
}

fn tighten_private_file_perms(path: &Path) -> io::Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
        let mut opts = fs::OpenOptions::new();
        opts.read(true);
        let flags = crate::util::O_NOFOLLOW | crate::util::O_NONBLOCK;
        if flags != 0 {
            opts.custom_flags(flags);
        }
        let f = opts.open(path)?;
        if !f.metadata()?.is_file() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                "SQLite telemetry file is not a regular file",
            ));
        }
        f.set_permissions(fs::Permissions::from_mode(0o600))?;
    }
    #[cfg(not(unix))]
    let _ = path;
    Ok(())
}

fn secure_wal_sidecars_post_open(db_path: &Path) -> io::Result<()> {
    for suffix in ["-wal", "-shm"] {
        let sp = sidecar_path(db_path, suffix);
        ensure_not_symlink_or_reparse(&sp)?;
        if sp.exists() {
            tighten_private_file_perms(&sp)?;
        }
    }
    Ok(())
}

/// Return the current UTC epoch timestamp in milliseconds using the same clock as `telemetry_events.ts_ms`.
pub fn telemetry_now_ms() -> i64 {
    clamp_i64(now_ms())
}

/// Write an owner-only `<state_dir>/telemetry.reset` marker file consumed by an online `reach serve`
/// daemon to advance `reset_epoch` and rotate `SessionLedger` salt.
pub fn write_external_reset_marker(state_dir: &Path) -> io::Result<()> {
    use std::io::Write as _;
    let marker = state_dir.join("telemetry.reset");
    ensure_not_symlink_or_reparse(&marker)?;
    let mut f = crate::auth::open_append_private_file(&marker)?;
    writeln!(f, "{}", now_ms())
}

/// Delete only rows recorded at or before `cutoff_ts_ms` from an active online `telemetry.db`
/// without touching newer post-clear events or unlinking the daemon's WAL inode.
pub fn clear_sqlite_db_up_to_ms(db_path: &Path, cutoff_ts_ms: i64) -> anyhow::Result<bool> {
    ensure_not_symlink_or_reparse(db_path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        ensure_not_symlink_or_reparse(&sidecar_path(db_path, suffix))?;
    }
    if !db_path.exists() {
        return Ok(false);
    }
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )?;
    let _ = conn.busy_timeout(Duration::from_millis(2500));
    conn.execute_batch("PRAGMA foreign_keys = ON; BEGIN IMMEDIATE;")?;
    let tx_res: rusqlite::Result<usize> = (|| {
        let mut deleted = conn.execute(
            "DELETE FROM telemetry_op_calls WHERE event_id IN (SELECT id FROM telemetry_events WHERE ts_ms <= ?1);",
            params![cutoff_ts_ms],
        )?;
        deleted += conn.execute(
            "DELETE FROM telemetry_events WHERE ts_ms <= ?1;",
            params![cutoff_ts_ms],
        )?;
        deleted += conn.execute(
            "DELETE FROM telemetry_daily_rollups WHERE NOT EXISTS (SELECT 1 FROM telemetry_events WHERE ts_ms > ?1);",
            params![cutoff_ts_ms],
        )?;
        Ok(deleted)
    })();
    match tx_res {
        Ok(deleted) => {
            conn.execute_batch("COMMIT;")?;
            if deleted > 0 {
                let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
            }
            Ok(deleted > 0)
        }
        Err(err) => {
            let _ = conn.execute_batch("ROLLBACK;");
            anyhow::bail!(
                "Failed to drain pre-clear telemetry.db rows while Reach Core is running ({err}); use Workbench Clear or POST /api/metrics/reset"
            );
        }
    }
}

/// Clear an existing `telemetry.db` on disk without unlinking an online daemon's WAL inode.
pub fn clear_sqlite_db_on_disk(db_path: &Path) -> anyhow::Result<bool> {
    clear_sqlite_db_on_disk_with_policy(db_path, false)
}

/// Clear an existing `telemetry.db` on disk without ever creating a file when absent.
/// When `allow_unlink_fallback` is `false` (daemon online), file unlinking and `VACUUM` are
/// suppressed so an active WAL connection in `reach serve` is never detached from its disk inode.
pub fn clear_sqlite_db_on_disk_with_policy(
    db_path: &Path,
    allow_unlink_fallback: bool,
) -> anyhow::Result<bool> {
    ensure_not_symlink_or_reparse(db_path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        ensure_not_symlink_or_reparse(&sidecar_path(db_path, suffix))?;
    }
    if !db_path.exists() {
        if allow_unlink_fallback {
            for suffix in ["-wal", "-shm", "-journal"] {
                let sp = sidecar_path(db_path, suffix);
                if sp.exists() {
                    let _ = fs::remove_file(&sp);
                }
            }
        }
        return Ok(false);
    }

    let last_err = match Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    ) {
        Ok(conn) => {
            let _ = conn.busy_timeout(Duration::from_millis(2500));
            let del_res = conn.execute_batch(
                "PRAGMA foreign_keys = ON;
                 BEGIN IMMEDIATE;
                 DELETE FROM telemetry_op_calls;
                 DELETE FROM telemetry_events;
                 DELETE FROM telemetry_daily_rollups;
                 COMMIT;",
            );
            match del_res {
                Ok(()) => {
                    let _ = conn.execute(
                        "DELETE FROM sqlite_sequence WHERE name IN ('telemetry_events', 'telemetry_op_calls');",
                        [],
                    );
                    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
                    if allow_unlink_fallback {
                        let _ = conn.execute_batch("VACUUM;");
                    }
                    return Ok(true);
                }
                Err(e) => e.to_string(),
            }
        }
        Err(e) => e.to_string(),
    };

    if !allow_unlink_fallback {
        anyhow::bail!(
            "Failed to clear active telemetry.db while Reach Core is running ({last_err}); use Workbench Clear or POST /api/metrics/reset"
        );
    }

    // Offline fallback for corrupt DB: remove main file + sidecars directly.
    fs::remove_file(db_path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        let sp = sidecar_path(db_path, suffix);
        if sp.exists() {
            fs::remove_file(&sp)?;
        }
    }
    Ok(true)
}

// ── Connection Open, Migration & Corruption Self-Heal ────────────────────────

fn open_and_migrate_once(db_path: &Path) -> Result<Connection, String> {
    verify_and_secure_db_paths(db_path, true).map_err(|e| e.to_string())?;
    let conn = Connection::open_with_flags(
        db_path,
        OpenFlags::SQLITE_OPEN_READ_WRITE
            | OpenFlags::SQLITE_OPEN_CREATE
            | OpenFlags::SQLITE_OPEN_NO_MUTEX,
    )
    .map_err(|e| format!("sqlite open: {e}"))?;

    conn.busy_timeout(Duration::from_millis(2500))
        .map_err(|e| format!("busy_timeout: {e}"))?;

    let quick_ok: String = conn
        .query_row("PRAGMA quick_check(1);", [], |r| r.get(0))
        .map_err(|e| format!("quick_check failed: {e}"))?;
    if !quick_ok.eq_ignore_ascii_case("ok") {
        return Err(format!("quick_check reported corruption: {quick_ok}"));
    }

    let user_ver: i32 = conn
        .query_row("PRAGMA user_version;", [], |r| r.get(0))
        .map_err(|e| format!("read user_version: {e}"))?;

    if !(0..=TELEMETRY_DB_SCHEMA_VERSION).contains(&user_ver) {
        return Err(format!(
            "unsupported telemetry.db user_version={user_ver} (expected 0..={TELEMETRY_DB_SCHEMA_VERSION})"
        ));
    }

    if user_ver == 0 {
        let _ = conn.execute_batch("PRAGMA auto_vacuum = INCREMENTAL;");
    }

    let journal_mode: String = conn
        .query_row("PRAGMA journal_mode = WAL;", [], |r| r.get(0))
        .map_err(|e| format!("enable WAL: {e}"))?;
    if !journal_mode.eq_ignore_ascii_case("wal") && !journal_mode.eq_ignore_ascii_case("memory") {
        return Err(format!("unexpected journal_mode={journal_mode}"));
    }
    secure_wal_sidecars_post_open(db_path).map_err(|e| e.to_string())?;

    conn.execute_batch(
        "PRAGMA synchronous = NORMAL;
         PRAGMA foreign_keys = ON;",
    )
    .map_err(|e| format!("pragmas: {e}"))?;

    conn.execute_batch(SCHEMA_V1_SQL)
        .map_err(|e| format!("migrate v1 schema: {e}"))?;
    ensure_v1_schema_columns(&conn)?;

    if user_ver < TELEMETRY_DB_SCHEMA_VERSION {
        conn.pragma_update(None, "user_version", TELEMETRY_DB_SCHEMA_VERSION)
            .map_err(|e| format!("set user_version: {e}"))?;
    }

    // Verify all 3 tables are queryable (catches corrupted table roots missed by 1-page check).
    for tbl in [
        "telemetry_events",
        "telemetry_op_calls",
        "telemetry_daily_rollups",
    ] {
        let exists: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_master WHERE type = 'table' AND name = ?1;",
                params![tbl],
                |r| r.get(0),
            )
            .map_err(|e| format!("verify {tbl}: {e}"))?;
        if exists != 1 {
            return Err(format!("missing required table {tbl}"));
        }
    }

    Ok(conn)
}

fn ensure_column_exists(
    conn: &Connection,
    table: &str,
    col: &str,
    col_def_sql: &str,
) -> Result<(), String> {
    if !matches!(table, "telemetry_events" | "telemetry_daily_rollups")
        || !matches!(
            col,
            "prior_saved_tok" | "events_total" | "events_ok" | "recovered_1turn_total"
        )
    {
        return Err(format!(
            "refusing unexpected schema identifier {table}.{col}"
        ));
    }
    let has_col: i64 = conn
        .query_row(
            &format!("SELECT COUNT(*) FROM pragma_table_info('{table}') WHERE name = ?1;"),
            params![col],
            |r| r.get(0),
        )
        .map_err(|e| format!("inspect {table}.{col}: {e}"))?;
    if has_col == 0 {
        conn.execute_batch(&format!(
            "ALTER TABLE {table} ADD COLUMN {col} {col_def_sql};"
        ))
        .map_err(|e| format!("add column {table}.{col}: {e}"))?;
    }
    Ok(())
}

fn ensure_v1_schema_columns(conn: &Connection) -> Result<(), String> {
    ensure_column_exists(conn, "telemetry_events", "prior_saved_tok", "INTEGER")?;
    conn.execute_batch(
        "CREATE INDEX IF NOT EXISTS idx_te_null_prior ON telemetry_events(id) WHERE prior_saved_tok IS NULL;
         CREATE INDEX IF NOT EXISTS idx_te_sess_turn ON telemetry_events(sess_hash, turn_idx, id);",
    )
    .map_err(|e| format!("create telemetry_events v1 perf indexes: {e}"))?;
    ensure_column_exists(
        conn,
        "telemetry_daily_rollups",
        "events_total",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_column_exists(
        conn,
        "telemetry_daily_rollups",
        "events_ok",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    ensure_column_exists(
        conn,
        "telemetry_daily_rollups",
        "recovered_1turn_total",
        "INTEGER NOT NULL DEFAULT 0",
    )?;
    Ok(())
}

fn quarantine_corrupt_db(db_path: &Path) -> io::Result<Option<PathBuf>> {
    ensure_not_symlink_or_reparse(db_path)?;
    for suffix in ["-wal", "-shm", "-journal"] {
        ensure_not_symlink_or_reparse(&sidecar_path(db_path, suffix))?;
    }
    let any_sidecar = ["-wal", "-shm", "-journal"]
        .iter()
        .any(|s| sidecar_path(db_path, s).exists());
    if !db_path.exists() && !any_sidecar {
        return Ok(None);
    }
    let ts = now_ms();
    let pid = std::process::id();
    let mut backup = sidecar_path(db_path, &format!(".corrupt.{ts}.{pid}"));
    for seq in 1..=256u32 {
        let collides = backup.exists()
            || ["-wal", "-shm", "-journal"]
                .iter()
                .any(|s| sidecar_path(&backup, s).exists());
        if !collides {
            break;
        }
        backup = sidecar_path(db_path, &format!(".corrupt.{ts}.{pid}.{seq}"));
    }
    let mut quarantined_main = None;
    if db_path.exists() {
        fs::rename(db_path, &backup)?;
        if let Err(e) = tighten_private_file_perms(&backup) {
            eprintln!(
                "Warning: failed to tighten permissions on {}: {e}",
                backup.display()
            );
        }
        quarantined_main = Some(backup.clone());
    }
    for suffix in ["-wal", "-shm", "-journal"] {
        let sp = sidecar_path(db_path, suffix);
        if sp.exists() {
            let sidecar_backup = sidecar_path(&backup, suffix);
            if fs::rename(&sp, &sidecar_backup).is_ok() {
                if let Err(e) = tighten_private_file_perms(&sidecar_backup) {
                    eprintln!(
                        "Warning: failed to tighten permissions on {}: {e}",
                        sidecar_backup.display()
                    );
                }
            } else {
                fs::remove_file(&sp)?;
            }
        }
        if sp.exists() {
            return Err(io::Error::other(format!(
                "lingering SQLite sidecar after quarantine: {}",
                sp.display()
            )));
        }
    }
    Ok(quarantined_main.or(Some(backup)))
}

fn open_with_self_heal(db_path: &Path) -> Result<Connection, String> {
    // Reject symlinks/reparse points immediately without renaming them.
    verify_and_secure_db_paths(db_path, false).map_err(|e| e.to_string())?;
    match open_and_migrate_once(db_path) {
        Ok(conn) => Ok(conn),
        Err(first_err) => {
            match quarantine_corrupt_db(db_path) {
                Ok(Some(backup)) => {
                    eprintln!(
                        "Quarantined corrupt telemetry DB to {} ({first_err}); rebuilding fresh DB",
                        backup.display()
                    );
                }
                Ok(None) => {}
                Err(rename_err) => {
                    return Err(format!(
                        "{first_err}; quarantine rename failed: {rename_err}"
                    ));
                }
            }
            open_and_migrate_once(db_path)
        }
    }
}

// ── Background Single-Writer Loop & Retention Archival ───────────────────────

fn run_db_worker(
    mut conn: Connection,
    db_path: PathBuf,
    rx: mpsc::Receiver<DbMsg>,
    mut active_epoch: u64,
    limits: RetentionLimits,
    dropped: Arc<AtomicU64>,
) {
    let flush_window = Duration::from_millis(limits.batch_flush_ms.max(10));
    let batch_cap = limits.batch_max_items.max(1);
    let mut pending: Vec<(u64, Box<TelemetryEventInsert>)> = Vec::with_capacity(batch_cap);
    let mut batch_deadline: Option<Instant> = None;
    let mut inserts_since_maint = 0usize;
    let mut sidecars_hardened = false;

    let _ = archive_and_prune(&mut conn, now_ms(), limits);
    let mut live_row_count: usize = conn
        .query_row("SELECT COUNT(*) FROM telemetry_events;", [], |r| {
            r.get::<_, i64>(0)
        })
        .unwrap_or(0)
        .max(0) as usize;
    let mut last_age_check = Instant::now();

    let flush_and_harden = |conn: &mut Connection,
                            pending: &mut Vec<(u64, Box<TelemetryEventInsert>)>,
                            epoch: u64,
                            sidecars_hardened: &mut bool|
     -> usize {
        let n = flush_pending_batch(conn, pending, epoch, &dropped);
        if n > 0 && !*sidecars_hardened {
            *sidecars_hardened = secure_wal_sidecars_post_open(&db_path).is_ok();
        }
        n
    };

    let mut stop = false;
    while !stop {
        let next_msg = match batch_deadline {
            None => rx.recv().map_err(|_| RecvTimeoutError::Disconnected),
            Some(deadline) => {
                let wait = deadline.saturating_duration_since(Instant::now());
                rx.recv_timeout(wait)
            }
        };

        match next_msg {
            Ok(first) => {
                let process_one = |msg: DbMsg,
                                   conn: &mut Connection,
                                   pending: &mut Vec<(u64, Box<TelemetryEventInsert>)>,
                                   batch_deadline: &mut Option<Instant>,
                                   active_epoch: &mut u64,
                                   inserts_since_maint: &mut usize,
                                   live_row_count: &mut usize,
                                   last_age_check: &mut Instant,
                                   sidecars_hardened: &mut bool|
                 -> bool {
                    match msg {
                        DbMsg::Record { epoch, event } => {
                            if epoch >= *active_epoch {
                                if pending.is_empty() {
                                    *batch_deadline = Some(Instant::now() + flush_window);
                                }
                                pending.push((epoch, event));
                            }
                            false
                        }
                        DbMsg::Flush(done) => {
                            let flushed =
                                flush_and_harden(conn, pending, *active_epoch, sidecars_hardened);
                            *inserts_since_maint += flushed;
                            *live_row_count = live_row_count.saturating_add(flushed);
                            *batch_deadline = None;
                            let _ = done.send(());
                            false
                        }
                        DbMsg::Maintain(done) => {
                            let flushed =
                                flush_and_harden(conn, pending, *active_epoch, sidecars_hardened);
                            *live_row_count = live_row_count.saturating_add(flushed);
                            *batch_deadline = None;
                            if let Ok(archived) = archive_and_prune(conn, now_ms(), limits) {
                                *live_row_count = live_row_count.saturating_sub(archived);
                            }
                            *last_age_check = Instant::now();
                            *inserts_since_maint = 0;
                            let _ = done.send(());
                            false
                        }
                        DbMsg::Reset { new_epoch, done } => {
                            if new_epoch > *active_epoch {
                                *active_epoch = new_epoch;
                            }
                            pending.clear();
                            *batch_deadline = None;
                            *inserts_since_maint = 0;
                            *last_age_check = Instant::now();
                            *sidecars_hardened = false;
                            dropped.store(0, Ordering::Relaxed);
                            let res = wipe_all_tables(conn);
                            if res.is_ok() {
                                *live_row_count = 0;
                            } else {
                                *live_row_count = conn
                                    .query_row("SELECT COUNT(*) FROM telemetry_events", [], |r| {
                                        r.get::<_, i64>(0)
                                    })
                                    .map_or(0, |n| usize::try_from(n.max(0)).unwrap_or(0));
                            }
                            let _ = secure_wal_sidecars_post_open(&db_path);
                            let _ = done.send(res);
                            false
                        }
                        DbMsg::Shutdown => true,
                    }
                };

                if process_one(
                    first,
                    &mut conn,
                    &mut pending,
                    &mut batch_deadline,
                    &mut active_epoch,
                    &mut inserts_since_maint,
                    &mut live_row_count,
                    &mut last_age_check,
                    &mut sidecars_hardened,
                ) {
                    stop = true;
                }
                while !stop && pending.len() < batch_cap {
                    let Ok(next) = rx.try_recv() else {
                        break;
                    };
                    if process_one(
                        next,
                        &mut conn,
                        &mut pending,
                        &mut batch_deadline,
                        &mut active_epoch,
                        &mut inserts_since_maint,
                        &mut live_row_count,
                        &mut last_age_check,
                        &mut sidecars_hardened,
                    ) {
                        stop = true;
                    }
                }

                let deadline_due = batch_deadline.is_some_and(|d| Instant::now() >= d);
                if !pending.is_empty() && (pending.len() >= batch_cap || deadline_due || stop) {
                    let flushed = flush_and_harden(
                        &mut conn,
                        &mut pending,
                        active_epoch,
                        &mut sidecars_hardened,
                    );
                    inserts_since_maint += flushed;
                    live_row_count = live_row_count.saturating_add(flushed);
                    batch_deadline = None;
                }
            }
            Err(RecvTimeoutError::Timeout) => {
                if !pending.is_empty() {
                    let flushed = flush_and_harden(
                        &mut conn,
                        &mut pending,
                        active_epoch,
                        &mut sidecars_hardened,
                    );
                    inserts_since_maint += flushed;
                    live_row_count = live_row_count.saturating_add(flushed);
                }
                batch_deadline = None;
            }
            Err(RecvTimeoutError::Disconnected) => {
                if !pending.is_empty() {
                    let _ = flush_and_harden(
                        &mut conn,
                        &mut pending,
                        active_epoch,
                        &mut sidecars_hardened,
                    );
                }
                break;
            }
        }

        let over_row_cap = live_row_count > limits.max_event_rows.max(1);
        let age_check_due = inserts_since_maint >= MAINTENANCE_INSERT_INTERVAL
            && last_age_check.elapsed() >= Duration::from_secs(600);
        if over_row_cap || age_check_due {
            if let Ok(archived) = archive_and_prune(&mut conn, now_ms(), limits) {
                live_row_count = live_row_count.saturating_sub(archived);
            }
            last_age_check = Instant::now();
            inserts_since_maint = 0;
        }
    }

    if !pending.is_empty() {
        let _ = flush_and_harden(
            &mut conn,
            &mut pending,
            active_epoch,
            &mut sidecars_hardened,
        );
    }
}

fn clamp_i64(v: u64) -> i64 {
    i64::try_from(v).unwrap_or(i64::MAX)
}

fn flush_pending_batch(
    conn: &mut Connection,
    pending: &mut Vec<(u64, Box<TelemetryEventInsert>)>,
    active_epoch: u64,
    dropped: &AtomicU64,
) -> usize {
    if pending.is_empty() {
        return 0;
    }
    let items: Vec<(u64, Box<TelemetryEventInsert>)> = std::mem::take(pending);
    let eligible = items
        .iter()
        .filter(|(epoch, _)| *epoch >= active_epoch)
        .count();
    if eligible == 0 {
        return 0;
    }
    let Ok(tx) = conn.transaction_with_behavior(TransactionBehavior::Immediate) else {
        dropped.fetch_add(eligible as u64, Ordering::Relaxed);
        return 0;
    };
    let mut written = 0usize;
    {
        let Ok(mut ev_stmt) = tx.prepare_cached(
            "INSERT INTO telemetry_events (
                ts_ms, reach_version, git_sha, profile_tag, sess_hash, turn_idx,
                agent_kind, outer_tool, outer_keys_json, max_tok_req, max_tok_eff,
                inner_ops_count, seq_motif, idioms_mask, dur_ms, raw_bytes, out_bytes,
                shell_saved_bytes, turns_saved, ctx_floor_tokens, prior_saved_tok, ok,
                err_cat, err_sub, tip_emitted, recovered_prev
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10, ?11,
                ?12, ?13, ?14, ?15, ?16, ?17,
                ?18, ?19, ?20, ?21, ?22,
                ?23, ?24, ?25, ?26
            );",
        ) else {
            dropped.fetch_add(eligible as u64, Ordering::Relaxed);
            return 0;
        };
        let Ok(mut op_stmt) = tx.prepare_cached(
            "INSERT INTO telemetry_op_calls (
                event_id, ts_ms, reach_version, agent_kind, op_name, call_form,
                keys_json, aliases_json, unknown_keys_json, clamps_json,
                shell_flavor, compact_mode, dur_ms, ok, err_cat, err_sub
            ) VALUES (
                ?1, ?2, ?3, ?4, ?5, ?6,
                ?7, ?8, ?9, ?10,
                ?11, ?12, ?13, ?14, ?15, ?16
            );",
        ) else {
            dropped.fetch_add(eligible as u64, Ordering::Relaxed);
            return 0;
        };

        for (epoch, ev) in items {
            if epoch < active_epoch {
                continue;
            }
            let agent_str = ev.agent_kind.as_str();
            let err_cat_s = ev.err_cat.map(ErrorCategory::as_str);
            let err_sub_s = ev.err_sub.map(ErrorSubkind::as_str);
            let tip_s = ev.tip_emitted.map(TipEmitted::as_str);
            let res = ev_stmt.execute(params![
                clamp_i64(ev.ts_ms),
                ev.reach_version.as_str(),
                ev.git_sha.as_str(),
                ev.profile_tag.as_str(),
                ev.sess_hash.as_str(),
                clamp_i64(ev.turn_idx),
                agent_str,
                ev.outer_tool,
                ev.outer_keys_json.as_str(),
                ev.max_tok_req.map(clamp_i64),
                ev.max_tok_eff.map(clamp_i64),
                clamp_i64(ev.inner_ops_count),
                ev.seq_motif.as_str(),
                i64::from(ev.idioms_mask),
                clamp_i64(ev.dur_ms),
                clamp_i64(ev.raw_bytes),
                clamp_i64(ev.out_bytes),
                clamp_i64(ev.shell_saved_bytes),
                clamp_i64(ev.turns_saved),
                clamp_i64(ev.ctx_floor_tokens),
                ev.prior_saved_tok.map(clamp_i64),
                i64::from(u8::from(ev.ok)),
                err_cat_s,
                err_sub_s,
                tip_s,
                i64::from(u8::from(ev.recovered_prev)),
            ]);
            if res.is_err() {
                continue;
            }
            let event_id = tx.last_insert_rowid();
            written += 1;
            for op in &ev.op_calls {
                let _ = op_stmt.execute(params![
                    event_id,
                    clamp_i64(op.ts_ms),
                    ev.reach_version.as_str(),
                    agent_str,
                    op.op_name,
                    op.call_form,
                    op.keys_json.as_str(),
                    op.aliases_json.as_deref(),
                    op.unknown_keys_json.as_deref(),
                    op.clamps_json.as_deref(),
                    op.shell_flavor,
                    op.compact_mode,
                    clamp_i64(op.dur_ms),
                    i64::from(u8::from(op.ok)),
                    op.err_cat.map(ErrorCategory::as_str),
                    op.err_sub.map(ErrorSubkind::as_str),
                ]);
            }
        }
    }
    if tx.commit().is_ok() {
        let failed = eligible.saturating_sub(written);
        if failed > 0 {
            dropped.fetch_add(failed as u64, Ordering::Relaxed);
        }
        written
    } else {
        dropped.fetch_add(eligible as u64, Ordering::Relaxed);
        0
    }
}

fn wipe_all_tables(conn: &mut Connection) -> Result<(), String> {
    conn.execute_batch(
        "PRAGMA foreign_keys = ON;
         BEGIN IMMEDIATE;
         DELETE FROM telemetry_op_calls;
         DELETE FROM telemetry_events;
         DELETE FROM telemetry_daily_rollups;
         COMMIT;",
    )
    .map_err(|err| {
        eprintln!("Telemetry v2 table reset failed: {err}");
        err.to_string()
    })?;
    let _ = conn.execute(
        "DELETE FROM sqlite_sequence WHERE name IN ('telemetry_events', 'telemetry_op_calls');",
        [],
    );
    let _ = conn.execute_batch("PRAGMA wal_checkpoint(TRUNCATE);");
    let _ = conn.execute_batch("PRAGMA incremental_vacuum;");
    Ok(())
}

/// Roll up rows older than `retention_days` or exceeding `max_event_rows` into
/// `telemetry_daily_rollups`, delete them (`ON DELETE CASCADE`), and run incremental vacuum.
pub(crate) fn archive_and_prune(
    conn: &mut Connection,
    now_epoch_ms: u64,
    limits: RetentionLimits,
) -> Result<usize, rusqlite::Error> {
    let retention_ms = limits.retention_days.saturating_mul(86_400_000);
    let age_cutoff_ms = clamp_i64(now_epoch_ms.saturating_sub(retention_ms));
    let max_rows = i64::try_from(limits.max_event_rows).unwrap_or(100_000);
    let mut total_archived = 0usize;

    for _ in 0..16 {
        let total_rows: i64 =
            conn.query_row("SELECT COUNT(*) FROM telemetry_events;", [], |r| r.get(0))?;
        let excess = (total_rows - max_rows).max(0);
        let aged_rows: i64 = conn.query_row(
            "SELECT COUNT(*) FROM telemetry_events WHERE ts_ms < ?1;",
            params![age_cutoff_ms],
            |r| r.get(0),
        )?;
        let need_prune = excess.max(aged_rows);
        if need_prune <= 0 {
            break;
        }
        let chunk = (need_prune as usize).min(ARCHIVE_CHUNK_LIMIT);
        let chunk_i64 = i64::try_from(chunk).unwrap_or(2048);
        let tx = conn.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Materialize `prior_saved_tok` onto surviving turns of any session being partially
        // archived (in case synthetic/legacy rows had `prior_saved_tok IS NULL`), guaranteeing
        // exact post-archival conservation of the quadratic compound replay floor!
        tx.execute(
            "WITH computed AS (
                SELECT
                    id,
                    COALESCE(
                        prior_saved_tok,
                        SUM(MAX(0, raw_bytes - out_bytes) / 4) OVER (
                            PARTITION BY sess_hash
                            ORDER BY turn_idx ASC, id ASC
                            ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                        ),
                        0
                    ) AS exact_prior
                FROM telemetry_events
            )
            UPDATE telemetry_events
            SET prior_saved_tok = (
                SELECT exact_prior FROM computed WHERE computed.id = telemetry_events.id
            )
            WHERE prior_saved_tok IS NULL
              AND sess_hash IN (
                  SELECT DISTINCT sess_hash FROM (
                      SELECT sess_hash FROM telemetry_events
                      WHERE ts_ms < ?1 OR id IN (
                          SELECT id FROM telemetry_events ORDER BY id ASC LIMIT ?2
                      )
                      ORDER BY id ASC
                      LIMIT ?3
                  )
              );",
            params![age_cutoff_ms, excess, chunk_i64],
        )?;

        // Select the oldest `chunk` rows that are either older than 90d or push total over cap,
        // computing their exact per-session compound replay token floor before deletion.
        tx.execute(
            "WITH sess_ranked AS (
                SELECT
                    id,
                    ts_ms,
                    reach_version,
                    git_sha,
                    profile_tag,
                    agent_kind,
                    outer_tool,
                    inner_ops_count,
                    turns_saved,
                    raw_bytes,
                    out_bytes,
                    ok,
                    err_cat,
                    recovered_prev,
                    COALESCE(
                        prior_saved_tok,
                        SUM(MAX(0, raw_bytes - out_bytes) / 4) OVER (
                            PARTITION BY sess_hash
                            ORDER BY turn_idx ASC, id ASC
                            ROWS BETWEEN UNBOUNDED PRECEDING AND 1 PRECEDING
                        ),
                        0
                    ) + (turns_saved * ctx_floor_tokens) AS marginal_replay_tok
                FROM telemetry_events
            ),
            doomed AS (
                SELECT * FROM sess_ranked
                WHERE ts_ms < ?1 OR id IN (
                    SELECT id FROM telemetry_events ORDER BY id ASC LIMIT ?2
                )
                ORDER BY id ASC
                LIMIT ?3
            )
            INSERT INTO telemetry_daily_rollups (
                day_utc, reach_version, git_sha, profile_tag, agent_kind,
                events_total, events_ok, recovered_1turn_total,
                cells_total, cells_ok, inner_ops_total, turns_saved,
                raw_bytes_total, out_bytes_total, replay_tok_saved
            )
            SELECT
                strftime('%Y-%m-%d', MAX(0, ts_ms) / 1000, 'unixepoch') AS day_utc,
                reach_version,
                git_sha,
                profile_tag,
                agent_kind,
                COUNT(*),
                SUM(CASE WHEN ok = 1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN recovered_prev = 1 THEN 1 ELSE 0 END),
                SUM(CASE WHEN outer_tool IN ('Explore', 'Exec') THEN 1 ELSE 0 END),
                SUM(CASE
                    WHEN outer_tool IN ('Explore', 'Exec') AND ok = 1 THEN 1
                    WHEN outer_tool IN ('Wait', 'Cancel') AND ok = 0
                         AND (inner_ops_count > 0 OR err_cat IN ('js_syntax', 'js_runtime')) THEN -1
                    ELSE 0
                END),
                SUM(inner_ops_count),
                SUM(turns_saved),
                SUM(raw_bytes),
                SUM(out_bytes),
                SUM(marginal_replay_tok)
            FROM doomed
            GROUP BY day_utc, reach_version, git_sha, profile_tag, agent_kind
            ON CONFLICT(day_utc, reach_version, git_sha, profile_tag, agent_kind) DO UPDATE SET
                events_total          = telemetry_daily_rollups.events_total + excluded.events_total,
                events_ok             = telemetry_daily_rollups.events_ok + excluded.events_ok,
                recovered_1turn_total = telemetry_daily_rollups.recovered_1turn_total + excluded.recovered_1turn_total,
                cells_total           = telemetry_daily_rollups.cells_total + excluded.cells_total,
                cells_ok              = telemetry_daily_rollups.cells_ok + excluded.cells_ok,
                inner_ops_total       = telemetry_daily_rollups.inner_ops_total + excluded.inner_ops_total,
                turns_saved           = telemetry_daily_rollups.turns_saved + excluded.turns_saved,
                raw_bytes_total       = telemetry_daily_rollups.raw_bytes_total + excluded.raw_bytes_total,
                out_bytes_total       = telemetry_daily_rollups.out_bytes_total + excluded.out_bytes_total,
                replay_tok_saved      = telemetry_daily_rollups.replay_tok_saved + excluded.replay_tok_saved;",
            params![age_cutoff_ms, excess, chunk_i64],
        )?;

        let deleted = tx.execute(
            "DELETE FROM telemetry_events
             WHERE id IN (
                 SELECT id FROM telemetry_events
                 WHERE ts_ms < ?1 OR id IN (
                     SELECT id FROM telemetry_events ORDER BY id ASC LIMIT ?2
                 )
                 ORDER BY id ASC
                 LIMIT ?3
             );",
            params![age_cutoff_ms, excess, i64::try_from(chunk).unwrap_or(2048)],
        )?;
        tx.commit()?;
        total_archived += deleted;
        if deleted == 0 {
            break;
        }
    }

    if total_archived > 0 {
        let _ = conn.execute_batch("PRAGMA incremental_vacuum(256);");
    }
    Ok(total_archived)
}

// ── Closed-World One-Way Zero-PII Valve ──────────────────────────────────────

fn is_valid_version_token(s: &str) -> bool {
    !s.is_empty()
        && s.len() <= 32
        && s.bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'+' | b'_'))
}

fn is_valid_git_sha_token(s: &str) -> bool {
    s == "unknown"
        || ((7..=12).contains(&s.len())
            && s.bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)))
}

fn is_valid_sess_hash(s: &str) -> bool {
    s.strip_prefix("s_").is_some_and(|hex_part| {
        hex_part.len() == 12
            && hex_part
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    })
}

fn is_valid_seq_motif(s: &str) -> bool {
    if s.is_empty() {
        return true;
    }
    if s.len() > 96 {
        return false;
    }
    s.split("->").all(|seg| {
        if seg == "..." {
            return true;
        }
        let base = seg.strip_suffix('+').unwrap_or(seg);
        OperationKind::from_name(base).is_some_and(|k| k.as_str() == base)
    })
}

fn filter_json_key_array<F>(raw_json: &str, allow: F) -> Option<String>
where
    F: Fn(&str) -> bool,
{
    let parsed: Vec<String> = serde_json::from_str(raw_json).ok()?;
    let mut kept: Vec<&str> = parsed
        .iter()
        .map(String::as_str)
        .filter(|k| allow(k))
        .collect();
    kept.sort_unstable();
    kept.dedup();
    if kept.is_empty() {
        None
    } else {
        serde_json::to_string(&kept).ok()
    }
}

fn enforce_zero_pii_valve(ev: &mut TelemetryEventInsert) {
    if !is_valid_version_token(&ev.reach_version) {
        ev.reach_version = "unknown".to_owned();
    }
    if !is_valid_git_sha_token(&ev.git_sha) {
        ev.git_sha = "unknown".to_owned();
    }
    if !is_valid_profile_tag(&ev.profile_tag) {
        ev.profile_tag = "unified:guided:canonical".to_owned();
    }
    if !is_valid_sess_hash(&ev.sess_hash) {
        ev.sess_hash = "s_000000000000".to_owned();
    }
    ev.outer_tool = sanitize_outer_tool_name(ev.outer_tool);
    ev.outer_keys_json =
        filter_json_key_array(&ev.outer_keys_json, |k| KNOWN_OUTER_KEY_SET.contains(&k))
            .unwrap_or_else(|| "[]".to_owned());
    if !is_valid_seq_motif(&ev.seq_motif) {
        ev.seq_motif.clear();
    }
    ev.turns_saved = ev.turns_saved.min(10_000);
    ev.ctx_floor_tokens = ev.ctx_floor_tokens.min(10_000_000);

    for op in &mut ev.op_calls {
        let kind = lookup_op_kind(op.op_name);
        op.op_name = kind.map_or("_unknown_op", OperationKind::js_name);
        op.call_form = if op.call_form == "pos" { "pos" } else { "obj" };
        op.keys_json = match kind {
            Some(k) => {
                let allowed = canonical_keys_for_op(k);
                filter_json_key_array(&op.keys_json, |key| allowed.contains(&key))
                    .unwrap_or_else(|| "[]".to_owned())
            }
            None => "[]".to_owned(),
        };
        op.aliases_json = op
            .aliases_json
            .as_deref()
            .and_then(|s| filter_json_key_array(s, is_safe_alias_bucket_key));
        let op_label = op.op_name;
        op.unknown_keys_json = op.unknown_keys_json.as_deref().and_then(|s| {
            let parsed: Vec<String> = serde_json::from_str(s).ok()?;
            let mut kept: Vec<String> = parsed
                .iter()
                .filter_map(|k| {
                    let lower = k.to_ascii_lowercase();
                    if k == "_other"
                        || matches!(
                            lower.as_str(),
                            "pat" | "pwd" | "pin" | "sid" | "pem" | "ssn" | "jwt"
                        )
                    {
                        Some("_other".to_owned())
                    } else {
                        classify_unknown_field_key(op_label, k, &[])
                    }
                })
                .collect();
            kept.sort_unstable();
            kept.dedup();
            (!kept.is_empty())
                .then(|| serde_json::to_string(&kept).ok())
                .flatten()
        });
        op.clamps_json = match (kind, op.clamps_json.as_deref()) {
            (Some(k), Some(s)) => {
                let allowed = canonical_keys_for_op(k);
                filter_json_key_array(s, |key| allowed.contains(&key))
            }
            _ => None,
        };
        op.shell_flavor = match op.shell_flavor {
            Some("pwsh") => Some("pwsh"),
            Some("bash") => Some("bash"),
            Some("cmd") => Some("cmd"),
            Some("argv") => Some("argv"),
            _ => None,
        };
        op.compact_mode = match op.compact_mode {
            Some("default") => Some("default"),
            Some("true") => Some("true"),
            Some("false") => Some("false"),
            _ => None,
        };
    }
}
