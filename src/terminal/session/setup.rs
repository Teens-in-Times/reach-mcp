use super::*;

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
