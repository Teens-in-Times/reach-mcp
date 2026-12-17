use crate::auth::Principal;
use anyhow::Result;
use serde::Serialize;
use std::{
    fs::{File, OpenOptions},
    io::Write,
    path::{Path, PathBuf},
    sync::Mutex,
    time::Instant,
};

/// No commands, paths, arguments, file contents or secrets are recorded.
/// The log is rotated by size, keeping exactly one previous generation.
const ROTATE_BYTES: u64 = 5 * 1024 * 1024;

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

struct Writer {
    file: Option<File>,
    bytes: u64,
    limit: u64,
}

pub struct Audit {
    path: PathBuf,
    writer: Mutex<Writer>,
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
        Ok(Self {
            path,
            writer: Mutex::new(Writer {
                file: Some(file),
                bytes,
                limit,
            }),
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
        self.write_line(&buf)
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
        self.write_line(&buf)
    }
    fn write_line(&self, line: &[u8]) -> Result<()> {
        let mut w = self.writer.lock().expect("audit lock");
        if w.file.is_none() || w.bytes + line.len() as u64 > w.limit {
            // Windows cannot rename a file that is still open: close, archive, reopen.
            if w.file.take().is_some() {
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
            w.bytes = file.metadata()?.len();
            w.file = Some(file);
        }
        let file = w.file.as_mut().expect("audit file");
        file.write_all(line)?;
        w.bytes += line.len() as u64;
        Ok(())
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
