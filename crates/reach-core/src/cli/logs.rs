//! Read-only log viewer (`reach logs [core|connect|audit] [--lines N] [-f]`).
use super::args::LogTarget;
use anyhow::Result;
use reach_core::{ReachHome, ops::logs::tail_log_file};
use std::{
    fs::File,
    io::{Read, Seek, SeekFrom, Write},
    path::PathBuf,
    time::Duration,
};

fn file_identity(meta: &std::fs::Metadata) -> Option<(u64, u64)> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt as _;
        Some((meta.dev(), meta.ino()))
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        None
    }
}

fn should_reset_offset(
    prev_id: Option<(u64, u64)>,
    curr_id: Option<(u64, u64)>,
    offset: u64,
    len: u64,
) -> bool {
    len < offset || (prev_id.is_some() && curr_id != prev_id)
}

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

    let (mut offset, mut last_id) = match std::fs::symlink_metadata(&path) {
        Ok(m) if !m.file_type().is_symlink() && m.is_file() => (m.len(), file_identity(&m)),
        _ => (0, None),
    };
    let mut interval = tokio::time::interval(Duration::from_millis(250));
    loop {
        tokio::select! {
            _ = tokio::signal::ctrl_c() => break,
            _ = interval.tick() => {
                let Ok(meta) = std::fs::symlink_metadata(&path) else {
                    offset = 0;
                    last_id = None;
                    continue;
                };
                if meta.file_type().is_symlink() || !meta.is_file() {
                    continue;
                }
                let curr_id = file_identity(&meta);
                let len = meta.len();
                if should_reset_offset(last_id, curr_id, offset, len) {
                    offset = 0;
                }
                last_id = curr_id;
                if len > offset
                    && let Ok(mut f) = File::open(&path)
                    && let Ok(fmeta) = f.metadata()
                    && (curr_id.is_none() || file_identity(&fmeta) == curr_id)
                    && f.seek(SeekFrom::Start(offset)).is_ok()
                {
                    let to_read = (len - offset).min(64 * 1024);
                    let mut buf = Vec::with_capacity(to_read as usize);
                    if f.take(to_read).read_to_end(&mut buf).is_ok() {
                        offset += buf.len() as u64;
                        print!("{}", String::from_utf8_lossy(&buf));
                        let _ = std::io::stdout().flush();
                    }
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::should_reset_offset;

    #[test]
    fn follow_detects_rotation_by_inode_change_even_when_size_grows() {
        // Same inode, grew -> keep offset.
        assert!(!should_reset_offset(Some((1, 100)), Some((1, 100)), 50, 80));
        // Same inode, truncated -> reset offset.
        assert!(should_reset_offset(Some((1, 100)), Some((1, 100)), 50, 10));
        // Different inode, new file already >= old offset -> reset offset.
        assert!(should_reset_offset(Some((1, 100)), Some((1, 101)), 50, 90));
        // No identity (Windows), truncated -> reset offset.
        assert!(should_reset_offset(None, None, 50, 10));
        assert!(!should_reset_offset(None, None, 50, 80));
    }
}
