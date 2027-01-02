use super::transport::{run_reader_thread, spawn_writer_thread};
use super::*;

#[cfg(windows)]
const WORKER_MEMORY_LIMIT_MB: u64 = 384;

static CACHED_EXE: OnceLock<PathBuf> = OnceLock::new();
pub(super) static NEXT_CELL_SEQ: AtomicU64 = AtomicU64::new(1);
static NEXT_WORKER_GEN: AtomicU64 = AtomicU64::new(1);
static CACHED_TEMP_DIR: OnceLock<PathBuf> = OnceLock::new();

pub(super) fn resolve_exe(override_exe: Option<&Path>) -> Result<PathBuf> {
    if let Some(p) = override_exe {
        return Ok(p.to_path_buf());
    }
    if let Some(p) = CACHED_EXE.get() {
        return Ok(p.clone());
    }
    let p = std::env::current_exe().context("resolve worker executable")?;
    let _ = CACHED_EXE.set(p.clone());
    Ok(p)
}

pub(super) fn temp_dir_cached() -> &'static Path {
    CACHED_TEMP_DIR.get_or_init(std::env::temp_dir).as_path()
}

pub(super) fn spawn_and_warm_worker(exe: &Path, pool_weak: Weak<WorkerPool>) -> Result<WarmWorker> {
    let spawned = spawn_worker_process(exe)?;
    let SpawnedWorker {
        stdin,
        stdout,
        stderr,
        stopper,
        is_alive,
        waiter,
    } = spawned;

    let worker_gen = NEXT_WORKER_GEN.fetch_add(1, Ordering::Relaxed);
    let created_at = Instant::now();
    let (cmd_tx, cmd_rx) = tokio_mpsc::channel::<WriterCmd>(WORKER_CMD_QUEUE_CAP);
    spawn_writer_thread(stdin, cmd_rx, Arc::clone(&stopper))?;

    let stderr_handle = thread::Builder::new()
        .name("reach-cm-e".to_string())
        .spawn(move || drain_bounded(stderr, MAX_WORKER_STDERR_BYTES))
        .context("spawn worker stderr thread")?;

    let (ready_tx, ready_rx) = std_mpsc::sync_channel::<std::result::Result<(), String>>(1);
    let (attach_tx, attach_rx) = std_mpsc::sync_channel::<Option<AttachPayload>>(1);
    let reuse_attach_tx = attach_tx.clone();
    let reuse_cmd_tx = cmd_tx.clone();
    let reader_stopper = Arc::clone(&stopper);
    let reuse_is_alive = Arc::clone(&is_alive);
    let synced_revs = Arc::new(Mutex::new(HashMap::new()));
    let reuse_synced_revs = Arc::clone(&synced_revs);
    let synced_tools_hash = Arc::new(AtomicU64::new(0));
    let reuse_synced_tools_hash = Arc::clone(&synced_tools_hash);

    thread::Builder::new()
        .name("reach-cm-r".to_string())
        .spawn(move || {
            run_reader_thread(super::transport::ReaderThreadArgs {
                stdout,
                ready_tx,
                attach_rx,
                reuse_attach_tx,
                reuse_cmd_tx,
                reader_stopper,
                reuse_is_alive,
                reuse_synced_revs,
                reuse_synced_tools_hash,
                waiter,
                stderr_handle,
                pool_weak,
                worker_gen,
                created_at,
            });
        })
        .context("spawn worker reader thread")?;

    let warm = WarmWorker {
        cmd_tx,
        attach_tx: Some(attach_tx),
        stopper,
        is_alive,
        synced_revs,
        synced_tools_hash,
        worker_gen,
        owner: None,
        cells_used: 0,
        created_at,
        idle_since: Instant::now(),
        armed: true,
    };

    match ready_rx.recv_timeout(WORKER_READY_TIMEOUT) {
        Ok(Ok(())) => Ok(warm),
        Ok(Err(err)) => Err(anyhow!("{err}")),
        Err(std_mpsc::RecvTimeoutError::Disconnected) => {
            Err(anyhow!("V8 worker exited before completing handshake"))
        }
        Err(std_mpsc::RecvTimeoutError::Timeout) => {
            Err(anyhow!("Timed out waiting for V8 worker startup"))
        }
    }
}

struct SpawnedWorker {
    stdin: std::fs::File,
    stdout: std::fs::File,
    stderr: std::fs::File,
    stopper: Arc<dyn Fn() + Send + Sync>,
    is_alive: Arc<dyn Fn() -> bool + Send + Sync>,
    waiter: Box<dyn FnOnce() -> Option<i32> + Send>,
}

#[cfg(windows)]
fn spawn_worker_process(exe: &Path) -> Result<SpawnedWorker> {
    use crate::windows_pty::{
        CommandLine, is_process_alive, spawn_piped_in_job_clean, wait_process,
    };
    let mut env = std::collections::BTreeMap::new();
    for key in ["SystemRoot", "SystemDrive", "WINDIR", "REACH_V8_JITLESS"] {
        if let Ok(val) = std::env::var(key) {
            env.insert(key.to_string(), val);
        }
    }
    let limits = crate::config::ExecLimits {
        max_processes: 1,
        max_memory_mb: Some(WORKER_MEMORY_LIMIT_MB),
        ..Default::default()
    };
    let exe_str = exe
        .to_str()
        .ok_or_else(|| anyhow!("worker executable path is not valid UTF-8"))?;
    let proc = spawn_piped_in_job_clean(
        exe_str,
        CommandLine::Args(&[WORKER_ARG]),
        temp_dir_cached(),
        &env,
        true,
        &limits,
    )?;
    let job = proc.job;
    let process = Arc::new(proc.process);
    let alive_proc = Arc::clone(&process);
    let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        let _ = job.terminate();
    });
    let is_alive: Arc<dyn Fn() -> bool + Send + Sync> =
        Arc::new(move || is_process_alive(&alive_proc));
    let waiter = Box::new(move || wait_process(&process).ok().flatten());
    Ok(SpawnedWorker {
        stdin: proc.stdin.context("missing worker stdin pipe")?,
        stdout: proc.stdout,
        stderr: proc.stderr,
        stopper,
        is_alive,
        waiter,
    })
}

#[cfg(not(windows))]
fn spawn_worker_process(exe: &Path) -> Result<SpawnedWorker> {
    use std::os::fd::OwnedFd;
    use std::process::{Command, Stdio};
    let mut cmd = Command::new(exe);
    cmd.arg(WORKER_ARG)
        .env_clear()
        .current_dir(temp_dir_cached());
    if let Ok(val) = std::env::var("REACH_V8_JITLESS") {
        cmd.env("REACH_V8_JITLESS", val);
    }
    let mut child = cmd
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()?;
    let stdin: std::fs::File = OwnedFd::from(child.stdin.take().context("worker stdin")?).into();
    let stdout: std::fs::File = OwnedFd::from(child.stdout.take().context("worker stdout")?).into();
    let stderr: std::fs::File = OwnedFd::from(child.stderr.take().context("worker stderr")?).into();
    struct ReapingChild(Option<std::process::Child>);
    impl Drop for ReapingChild {
        fn drop(&mut self) {
            if let Some(mut c) = self.0.take() {
                let _ = c.kill();
                let _ = c.wait();
            }
        }
    }
    let slot = Arc::new(Mutex::new(ReapingChild(Some(child))));
    let kill_slot = Arc::clone(&slot);
    let alive_slot = Arc::clone(&slot);
    let stopper: Arc<dyn Fn() + Send + Sync> = Arc::new(move || {
        if let Some(c) = lock_or_recover(&kill_slot).0.as_mut() {
            let _ = c.kill();
        }
    });
    let is_alive: Arc<dyn Fn() -> bool + Send + Sync> = Arc::new(move || {
        lock_or_recover(&alive_slot)
            .0
            .as_mut()
            .is_some_and(|c| matches!(c.try_wait(), Ok(None)))
    });
    let waiter = Box::new(move || {
        let mut backoff_ms = 2u64;
        loop {
            {
                let mut guard = lock_or_recover(&slot);
                let c = guard.0.as_mut()?;
                match c.try_wait() {
                    Ok(Some(status)) => {
                        guard.0.take();
                        return status.code();
                    }
                    Ok(None) => {}
                    Err(_) => {
                        guard.0.take();
                        return None;
                    }
                }
            }
            thread::sleep(Duration::from_millis(backoff_ms));
            backoff_ms = match backoff_ms {
                2 => 5,
                5 => 10,
                _ => 25,
            };
        }
    });
    Ok(SpawnedWorker {
        stdin,
        stdout,
        stderr,
        stopper,
        is_alive,
        waiter,
    })
}
