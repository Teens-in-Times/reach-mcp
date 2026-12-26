use super::*;
use crate::types::ProcOpenArgs;
use std::path::Path;

pub(crate) const MAX_EXPIRED_EPHEMERAL: usize = 512;
pub(crate) const MAX_LEDGER_ENTRIES: usize = 10_000;
pub(crate) const LEDGER_SOFT_LIMIT: usize = 9_500;
pub(super) const CALLER_ID_TOMBSTONE_TTL: Duration = Duration::from_secs(7 * 24 * 60 * 60);

#[derive(Debug, Clone)]
pub(crate) struct ExpiredTerminalTombstone {
    pub(super) record: Record,
    pub(super) expired_at_ms: u64,
}

impl ExpiredTerminalTombstone {
    pub(crate) fn from_record(mut record: Record) -> Self {
        record.screen = None;
        record.stream = None;
        record.output_closed = true;
        record.output_expired = true;
        let expired_at_ms = record.ended_ms.unwrap_or(record.last_client_ms);
        Self {
            record,
            expired_at_ms,
        }
    }

    pub(super) fn is_ttl_expired(&self, now_ms: u64) -> bool {
        let ttl_ms = u64::try_from(CALLER_ID_TOMBSTONE_TTL.as_millis()).unwrap_or(u64::MAX);
        now_ms.saturating_sub(self.expired_at_ms) > ttl_ms
    }
}

impl Terminals {
    pub(super) fn validate_env_and_cwd(
        cwd: &Path,
        env: &std::collections::BTreeMap<String, String>,
    ) -> Result<()> {
        if !cwd.is_absolute()
            || !cwd.is_dir()
            || env.len() > 128
            || env.iter().map(|(k, v)| k.len() + v.len()).sum::<usize>() > 16384
            || env
                .iter()
                .any(|(k, v)| k.contains(['=', '\0']) || k.is_empty() || v.contains('\0'))
        {
            return Err(Failure::invalid("Invalid working directory or environment"));
        }
        Ok(())
    }

    pub(super) fn build_pty_command(
        &self,
        cwd: &Path,
        a: &ProcOpenArgs,
    ) -> Result<(String, CommandBuilder)> {
        Self::validate_env_and_cwd(cwd, &a.env)?;
        if let Some(argv) = &a.argv {
            if argv.is_empty()
                || argv.len() > 128
                || argv.iter().any(|s| s.contains('\0'))
                || argv[0].is_empty()
                || argv.iter().map(String::len).sum::<usize>() > 24000
            {
                return Err(Failure::invalid("Invalid argv for proc_open"));
            }
            let mut command = CommandBuilder::new(&argv[0]);
            command.args(&argv[1..]);
            command.cwd(cwd);
            command.env("TERM", "xterm-256color");
            for (k, v) in &a.env {
                command.env(k, v);
            }
            return Ok((argv[0].clone(), command));
        }
        let resolved_shell = a.shell.unwrap_or(self.limits.default_shell).resolve();
        let (default_program, default_args): (String, Vec<String>) = if cfg!(windows) {
            match resolved_shell {
                crate::ShellKind::Pwsh => (
                    "pwsh.exe".into(),
                    vec!["-NoLogo".into(), "-NoProfile".into()],
                ),
                crate::ShellKind::Cmd => {
                    if a.command.is_none() {
                        (
                            "cmd.exe".into(),
                            vec!["/D".into(), "/K".into(), "chcp 65001>nul".into()],
                        )
                    } else {
                        ("cmd.exe".into(), vec!["/D".into(), "/C".into()])
                    }
                }
                crate::ShellKind::Bash => {
                    let bash = crate::config::detected_shells()
                        .bash_path
                        .as_ref()
                        .map(|p| p.to_string_lossy().into_owned())
                        .ok_or_else(|| {
                            Failure::new(
                                Code::NotFound,
                                "Git Bash was not found on this Windows host",
                                "Install Git for Windows or specify an explicit argv.",
                            )
                        })?;
                    (bash, vec!["--noprofile".into(), "--norc".into()])
                }
                crate::ShellKind::Powershell | crate::ShellKind::Auto => (
                    "powershell.exe".into(),
                    vec!["-NoLogo".into(), "-NoProfile".into()],
                ),
            }
        } else {
            ("bash".into(), vec!["--noprofile".into(), "--norc".into()])
        };
        let mut command = CommandBuilder::new(&default_program);
        command.args(&default_args);
        if let Some(cmd_str) = &a.command {
            if cmd_str.contains('\0') {
                return Err(Failure::invalid("command must not contain NUL bytes"));
            }
            if cfg!(windows) && matches!(resolved_shell, crate::ShellKind::Cmd) {
                command.arg(cmd_str);
            } else if cfg!(windows) && !matches!(resolved_shell, crate::ShellKind::Bash) {
                command.args(["-Command", cmd_str]);
            } else {
                command.args(["-c", cmd_str]);
            }
        }
        command.cwd(cwd);
        command.env("TERM", "xterm-256color");
        for (k, v) in &a.env {
            command.env(k, v);
        }
        Ok((default_program, command))
    }

    pub(super) fn resolve_open_command(
        &self,
        cwd: &Path,
        a: &ProcOpenArgs,
    ) -> Result<(String, Option<CommandBuilder>)> {
        if a.pty {
            let (prog, cmd) = self.build_pty_command(cwd, a)?;
            Ok((prog, Some(cmd)))
        } else {
            Self::validate_env_and_cwd(cwd, &a.env)?;
            if let Some(argv) = &a.argv {
                if argv.is_empty()
                    || argv.len() > 128
                    || argv.iter().any(|s| s.contains('\0'))
                    || argv[0].is_empty()
                    || argv.iter().map(String::len).sum::<usize>() > 24000
                {
                    return Err(Failure::invalid("Invalid argv for proc_open"));
                }
                Ok((argv[0].clone(), None))
            } else {
                let cmd_str = a.command.as_deref().unwrap_or("");
                if cmd_str.contains('\0') {
                    return Err(Failure::invalid("command must not contain NUL bytes"));
                }
                let effective_shell = a.shell.unwrap_or(self.limits.default_shell);
                let prog = if cfg!(windows) {
                    effective_shell.resolve().as_str().to_owned()
                } else {
                    "bash".to_owned()
                };
                Ok((prog, None))
            }
        }
    }
}

pub(super) fn normalize_open_args(a: &mut ProcOpenArgs) -> Result<()> {
    if !a.args.is_empty() && a.program.is_none() {
        return Err(Failure::invalid("`args` requires `program` in proc_open"));
    }
    if a.program.is_some() && (a.command.is_some() || a.argv.is_some()) {
        return Err(Failure::invalid(
            "Provide only one of `command`, `argv`, or `program`",
        ));
    }
    if a.command.is_some() && a.argv.is_some() {
        return Err(Failure::invalid(
            "Provide either `command` or `argv`, not both",
        ));
    }
    if let Some(prog) = a.program.take() {
        let mut argv = Vec::with_capacity(1 + a.args.len());
        argv.push(prog);
        argv.extend(std::mem::take(&mut a.args));
        a.argv = Some(argv);
    }
    if !a.pty && a.command.is_none() && a.argv.is_none() {
        return Err(Failure::invalid(
            "Piped proc_open (pty: false) requires `command`, `argv`, or `program`",
        ));
    }
    Ok(())
}

/// Load persisted terminal metadata from disk, interrupt any previously active entries,
/// enforce the soft ledger cap, and return live-index `sessions` plus `tombstones`.
pub(super) type LoadedLedger = (
    HashMap<Uuid, Arc<Session>>,
    HashMap<Uuid, ExpiredTerminalTombstone>,
);

pub(super) fn load_persisted_ledger(root: &Path, now_ms: u64) -> Result<LoadedLedger> {
    use crate::terminal::record::Stored;
    use std::collections::HashSet;
    use std::fs;

    let mut sessions = HashMap::new();
    let mut tombstones: HashMap<Uuid, ExpiredTerminalTombstone> = HashMap::new();
    let mut dirty_tombstones: HashSet<Uuid> = HashSet::new();
    let mut ephemeral_expired: Vec<(Record, bool)> = Vec::new();
    let mut delete_ids: Vec<Uuid> = Vec::new();

    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        if path.extension().and_then(|p| p.to_str()) != Some("json") {
            continue;
        }
        if fs::metadata(&path)?.len() > 65536 {
            return Err(Failure::new(
                Code::CapacityExceeded,
                "Terminal metadata ledger exceeds limits",
                "Inspect private state or choose a new state namespace.",
            ));
        }
        let stored: Stored = serde_json::from_slice(&fs::read(path)?).map_err(|e| {
            Failure::new(
                Code::Internal,
                e.to_string(),
                "Repair damaged terminal metadata before serving.",
            )
        })?;
        let mut r = stored.into_record();
        let mut changed = false;
        if r.state.active() {
            r.state = State::Interrupted;
            r.ended_ms = Some(now_ms);
            changed = true;
        }
        if !r.output_closed {
            r.output_closed = true;
            changed = true;
        }
        if !r.output_expired {
            r.output_expired = true;
            changed = true;
        }
        if r.caller_id {
            let tombstone = ExpiredTerminalTombstone::from_record(r);
            if tombstone.is_ttl_expired(now_ms) {
                delete_ids.push(tombstone.record.terminal_id);
            } else {
                if changed {
                    dirty_tombstones.insert(tombstone.record.terminal_id);
                }
                tombstones.insert(tombstone.record.terminal_id, tombstone);
            }
        } else {
            ephemeral_expired.push((r, changed));
        }
    }

    ephemeral_expired
        .sort_by_key(|(r, _)| std::cmp::Reverse(r.ended_ms.unwrap_or(r.last_client_ms)));
    for (idx, (r, changed)) in ephemeral_expired.into_iter().enumerate() {
        if idx < MAX_EXPIRED_EPHEMERAL {
            if changed {
                save(root, &r)?;
            }
            sessions.insert(r.terminal_id, Session::new(root.to_path_buf(), r, None));
        } else {
            delete_ids.push(r.terminal_id);
        }
    }

    let max_tombstones = LEDGER_SOFT_LIMIT.saturating_sub(sessions.len());
    if tombstones.len() > max_tombstones {
        let mut order: Vec<(u64, u64, Uuid)> = tombstones
            .values()
            .map(|t| (t.expired_at_ms, t.record.created_ms, t.record.terminal_id))
            .collect();
        order.sort_unstable();
        let evict_count = tombstones.len() - max_tombstones;
        for (_, _, id) in order.into_iter().take(evict_count) {
            tombstones.remove(&id);
            dirty_tombstones.remove(&id);
            delete_ids.push(id);
        }
    }

    for id in dirty_tombstones {
        if let Some(tombstone) = tombstones.get(&id) {
            save(root, &tombstone.record)?;
        }
    }
    for id in delete_ids {
        let _ = fs::remove_file(root.join(format!("{id}.json")));
    }

    Ok((sessions, tombstones))
}
