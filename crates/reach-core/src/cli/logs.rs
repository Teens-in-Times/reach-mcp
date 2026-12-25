//! Read-only log viewer (`reach logs [core|connect|audit] [--lines N] [-f]`).
use super::args::LogTarget;
use anyhow::Result;
use reach_core::{ReachHome, ops::logs::tail_log_file};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom},
    path::PathBuf,
    time::Duration,
};

const MAX_TAIL_BYTES: usize = 512 * 1024;

fn target_log_path(home: &ReachHome, target: LogTarget) -> PathBuf {
    match target {
        LogTarget::Core => home.core_log_file(),
        LogTarget::Connect => home.connect_log_file(),
        LogTarget::Audit => home.audit_log_file(),
    }
}

pub(crate) async fn cmd_logs(
    home: &ReachHome,
    target: LogTarget,
    lines: usize,
    follow: bool,
) -> Result<()> {
    let path = target_log_path(home, target);
    let initial = tail_log_file(&path, lines, MAX_TAIL_BYTES, None)?;
    for line in &initial {
        println!("{line}");
    }
    if !follow {
        if initial.is_empty() && !path.exists() {
            eprintln!("No log file yet at {}", path.display());
        }
        return Ok(());
    }

    let mut offset = std::fs::metadata(&path).map(|m| m.len()).unwrap_or(0);
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = interval.tick() => {
                let Ok(meta) = std::fs::metadata(&path) else {
                    offset = 0;
                    continue;
                };
                let len = meta.len();
                if len < offset {
                    // Log rotated.
                    offset = 0;
                }
                if len > offset
                    && let Ok(mut f) = File::open(&path)
                    && f.seek(SeekFrom::Start(offset)).is_ok()
                {
                    let to_read = (len - offset).min(64 * 1024);
                    let mut buf = Vec::with_capacity(to_read as usize);
                    if f.take(to_read).read_to_end(&mut buf).is_ok() {
                        offset += buf.len() as u64;
                        print!("{}", String::from_utf8_lossy(&buf));
                    }
                }
            }
        }
    }
    Ok(())
}
