//! Clap CLI definitions, flag enums, duration/preset parsers, and `REACH_HOME` config loading.
use super::upgrade::DEFAULT_UPGRADE_REPO;
use anyhow::{Context, Result, bail, ensure};
use clap::{Parser, Subcommand, ValueEnum};
use reach_core::{Config, ReachHome};
use std::path::PathBuf;

#[derive(Parser)]
#[command(
    name = "reach",
    version,
    about = "A standalone Rust remote hand for MCP clients",
    arg_required_else_help = true
)]
pub(crate) struct Args {
    /// Override REACH_HOME directory (default: REACH_HOME env, portable dir, or OS config dir).
    #[arg(short = 'H', long = "home", global = true)]
    pub(crate) home: Option<PathBuf>,
    /// Optional escape hatch: explicit config.json path (derives REACH_HOME from parent dir).
    #[arg(long = "config", global = true)]
    pub(crate) config: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Command,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum LogTarget {
    Core,
    Connect,
    Audit,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, ValueEnum)]
pub(crate) enum ScopePreset {
    Full,
    Write,
    Read,
}

impl ScopePreset {
    pub(crate) fn scopes(self) -> Vec<String> {
        match self {
            Self::Full => vec!["*".to_owned()],
            Self::Write => vec!["read".to_owned(), "write".to_owned()],
            Self::Read => vec!["read".to_owned()],
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum Command {
    /// Initialize REACH_HOME with a minimal v4 config.json and credential store.
    Init {
        /// Default workspace directory (defaults to current working directory).
        #[arg(long)]
        cwd: Option<PathBuf>,
        #[arg(long, default_value = "127.0.0.1:42373")]
        listen: std::net::SocketAddr,
        #[arg(long, default_value = "127.0.0.1:42374")]
        admin_listen: std::net::SocketAddr,
        /// Disable local admin UI listener (`admin_listen: null`).
        #[arg(long)]
        no_admin: bool,
        /// Create `reach.portable` marker in REACH_HOME for portable mode.
        #[arg(long)]
        portable: bool,
        /// Also create a starter `connect.json` in REACH_HOME.
        #[arg(long)]
        with_connect: bool,
    },
    /// Start Reach (and sibling `reach-connect` when configured).
    Up {
        /// Run `reach` in the foreground instead of detaching.
        #[arg(long)]
        foreground: bool,
        /// Only start `reach` core; do not auto-start `reach-connect`.
        #[arg(long)]
        core_only: bool,
    },
    /// Gracefully stop `reach-connect` (if running) and `reach`.
    Down {
        /// Only stop `reach` core; leave `reach-connect` untouched.
        #[arg(long)]
        core_only: bool,
    },
    /// Restart Reach (`down` + `up` + health probe).
    Restart {
        /// Only restart `reach` core; leave `reach-connect` untouched.
        #[arg(long)]
        core_only: bool,
    },
    /// Low-level core-only server primitive.
    Serve {
        #[arg(long)]
        background: bool,
    },
    /// Low-level core-only graceful stop primitive.
    Stop,
    /// Aggregated status of Core, Connect, OS Service, and ConPTY runtime.
    Status {
        /// Emit machine-readable JSON instead of human-readable summary.
        #[arg(long)]
        json: bool,
    },
    /// Deep diagnostics (config/connect validation, version match, ConPTY, ports, shells, disk).
    Diag,
    /// View trailing lines of core, connect, or audit logs.
    Logs {
        #[arg(value_enum, default_value_t = LogTarget::Core)]
        target: LogTarget,
        #[arg(short = 'n', long, default_value_t = 100)]
        lines: usize,
        /// Continuously follow newly appended log lines.
        #[arg(short = 'f', long)]
        follow: bool,
    },
    /// Issue a one-time login link for the local management UI.
    Ui {
        #[arg(long)]
        no_open: bool,
    },
    /// Run the native Windows system tray companion.
    Tray {
        /// Launch tray detached in the background without holding the terminal.
        #[arg(long)]
        background: bool,
    },
    /// Transactionally upgrade Reach binaries from GitHub Releases or a local release archive.
    Upgrade {
        /// Target release version tag (e.g. `v4.0.0`; defaults to latest release).
        #[arg(long)]
        version: Option<String>,
        /// Offline upgrade from a local `.zip` or `.tar.gz` release archive.
        #[arg(long)]
        file: Option<PathBuf>,
        /// Expected SHA-256 hex digest for `--file` (or read from adjacent `SHA256SUMS.txt`).
        #[arg(long)]
        sha256: Option<String>,
        /// GitHub repository `<owner>/<name>` for online release discovery.
        #[arg(long, default_value = DEFAULT_UPGRADE_REPO)]
        repo: String,
        /// Upgrade only Reach Core assets, leaving reach-connect / reach-relay running and untouched.
        #[arg(long)]
        core_only: bool,
        /// Replace binaries without automatically restarting Reach services.
        #[arg(long)]
        no_restart: bool,
        /// Internal: download, verify, pre-check, and stage archive + runner without swapping.
        #[arg(long, hide = true)]
        stage_only: bool,
        /// Internal: override target install directory when invoked from a detached temp runner.
        #[arg(long, hide = true)]
        install_dir: Option<PathBuf>,
        /// Internal: fail closed if no SHA-256 digest is available for `--file`.
        #[arg(long, hide = true)]
        require_sha256: bool,
        /// Internal: remove the staged `--file` archive after Phase 2 completes.
        #[arg(long, hide = true)]
        cleanup_staged_archive: bool,
    },
    /// Restore the previous Reach version from the single-slot `.rollback/` backup.
    Rollback {
        /// Restore only Reach Core assets, leaving reach-connect / reach-relay running and untouched.
        #[arg(long)]
        core_only: bool,
        /// Restore binaries without automatically restarting Reach services.
        #[arg(long)]
        no_restart: bool,
        /// Internal: override target install directory when invoked from a detached temp runner.
        #[arg(long, hide = true)]
        install_dir: Option<PathBuf>,
    },
    /// Manage MCP bearer credentials.
    Token {
        #[command(subcommand)]
        command: Box<TokenCommand>,
    },
    /// Install, uninstall, control, or inspect the OS background service.
    Service {
        #[command(subcommand)]
        command: ServiceCommand,
    },
    /// Inspect or clear local-only Telemetry v2 SQLite summaries (100% offline, zero phone-home).
    Telemetry {
        #[command(subcommand)]
        command: TelemetryCommand,
    },
    /// Validate config.json and credential store.
    Check,
    /// Print the exposed MCP tool catalog JSON.
    Catalog,
}

#[derive(Subcommand)]
pub(crate) enum TelemetryCommand {
    /// Print an offline summary or A-vs-B version comparison from `<state_dir>/telemetry.db`.
    Summary {
        /// Filter to a single Reach version (e.g. `0.5.0` or `current`).
        #[arg(long)]
        version: Option<String>,
        /// Compare two Reach versions side-by-side (`<v1>..<v2>`).
        #[arg(long)]
        compare: Option<String>,
        /// Restrict lookback window to the last N days (`1..=3650`).
        #[arg(long)]
        days: Option<u32>,
    },
    /// Clear all local telemetry files (`telemetry.db` and `telemetry.json`).
    Clear,
}

#[derive(Subcommand)]
pub(crate) enum ServiceCommand {
    /// Register user-level OS autostart service (no UAC/root required).
    Install {
        /// Skip registering the tray autostart hook (Windows).
        #[arg(long)]
        no_tray: bool,
    },
    /// Remove the user-level OS autostart service.
    Uninstall,
    /// Inspect OS service registration status.
    Status,
    /// Start the registered OS service.
    Start,
    /// Gracefully stop Reach and the registered OS service.
    Stop,
}

#[derive(Subcommand)]
pub(crate) enum TokenCommand {
    Issue {
        #[arg(long)]
        principal: String,
        #[arg(long, default_value = "MCP client")]
        label: String,
        /// Scope preset (`full`, `write`, `read`); overrides default `--scopes`.
        #[arg(long, value_enum)]
        preset: Option<ScopePreset>,
        #[arg(long, value_delimiter = ',')]
        scopes: Option<Vec<String>>,
        /// Human-readable TTL duration (e.g. `15m`, `1h`, `24h`, `30d`); overrides `--ttl-hours`.
        #[arg(long)]
        ttl: Option<String>,
        #[arg(long, default_value_t = 720)]
        ttl_hours: u64,
        /// Optional short-lived TTL in seconds (10..=315360000); overrides `--ttl` / `--ttl-hours`.
        #[arg(long)]
        ttl_seconds: Option<u64>,
        #[arg(long)]
        token_file: Option<PathBuf>,
        /// Filesystem path policy: `all` (default), `allow`, or `deny`.
        #[arg(long = "path-mode")]
        path_mode: Option<String>,
        #[arg(long = "root")]
        roots: Vec<PathBuf>,
        #[arg(long = "deny-path")]
        denied_paths: Vec<PathBuf>,
        /// Client prompt mode override: `auto` (default), `code`, or `remote`.
        #[arg(long = "mode")]
        mode: Option<String>,
        /// Client tool surface override: `auto` (default), `split` (4-tool), or `unified` (3-tool).
        #[arg(long = "surface")]
        surface: Option<String>,
        /// Credential default working directory override (`<absolute path>`, `auto`, or `clear`).
        #[arg(long = "default-cwd")]
        default_cwd: Option<String>,
        /// Optional per-credential max output token budget (`<N>`, `auto`, or `clear`).
        #[arg(long = "max-output-tokens")]
        max_output_tokens: Option<String>,
    },
    List,
    Revoke {
        id: String,
    },
    Update {
        id: String,
        /// Switch path policy mode: `all`, `allow`, or `deny`.
        #[arg(long = "path-mode")]
        path_mode: Option<String>,
        #[arg(long = "root", conflicts_with_all = ["add", "remove", "denied_paths"])]
        roots: Vec<PathBuf>,
        #[arg(long = "add", conflicts_with = "denied_paths")]
        add: Vec<PathBuf>,
        #[arg(long = "remove", conflicts_with = "denied_paths")]
        remove: Vec<PathBuf>,
        #[arg(long = "deny-path", conflicts_with_all = ["roots", "add", "remove"])]
        denied_paths: Vec<PathBuf>,
        /// Update client prompt mode override (`auto`, `code`, or `remote`).
        #[arg(long = "mode")]
        mode: Option<String>,
        /// Update client tool surface override (`auto`, `split`, or `unified`).
        #[arg(long = "surface")]
        surface: Option<String>,
        /// Update credential default working directory (`<absolute path>`, `auto`, or `clear`).
        #[arg(long = "default-cwd")]
        default_cwd: Option<String>,
        /// Update per-credential max output token budget (`<N>`, `auto`, or `clear`).
        #[arg(long = "max-output-tokens")]
        max_output_tokens: Option<String>,
    },
}

pub(crate) fn parse_ttl_duration(raw: &str) -> Result<u64> {
    let trimmed = raw.trim();
    ensure!(!trimmed.is_empty(), "Empty --ttl duration");
    let (num_part, mult) = if let Some(s) = trimmed.strip_suffix('s') {
        (s, 1u64)
    } else if let Some(m) = trimmed.strip_suffix('m') {
        (m, 60u64)
    } else if let Some(h) = trimmed.strip_suffix('h') {
        (h, 3600u64)
    } else if let Some(d) = trimmed.strip_suffix('d') {
        (d, 86_400u64)
    } else {
        bail!("Invalid --ttl '{raw}' (expected suffix s, m, h, or d; e.g. 15m, 1h, 24h, 30d)");
    };
    let value: u64 = num_part
        .parse()
        .with_context(|| format!("Invalid --ttl number in '{raw}'"))?;
    let secs = value
        .checked_mul(mult)
        .context("--ttl duration overflowed u64")?;
    ensure!(
        (10..=315_360_000).contains(&secs),
        "--ttl must resolve to 10..=315360000 seconds, got {secs}s"
    );
    Ok(secs)
}

pub(crate) fn parse_cli_path_mode(raw: &str) -> Result<reach_core::auth::PathMode> {
    reach_core::auth::PathMode::parse(raw)
        .with_context(|| format!("Invalid --path-mode '{raw}' (expected all, allow, or deny)"))
}

pub(crate) fn parse_cli_prompt_mode(raw: &str) -> Result<Option<reach_core::config::PromptMode>> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    reach_core::config::PromptMode::parse(trimmed)
        .map(Some)
        .with_context(|| format!("Invalid --mode '{raw}' (expected auto, code, or remote)"))
}

pub(crate) fn parse_cli_tool_surface(raw: &str) -> Result<Option<reach_core::types::ToolSurface>> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto") {
        return Ok(None);
    }
    reach_core::types::ToolSurface::parse(trimmed)
        .map(Some)
        .with_context(|| format!("Invalid --surface '{raw}' (expected auto, split, or unified)"))
}

pub(crate) fn parse_cli_max_output_tokens(raw: &str) -> Result<Option<usize>> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("clear")
        || trimmed.eq_ignore_ascii_case("inherit")
    {
        return Ok(None);
    }
    let val: usize = trimmed.parse().with_context(|| {
        format!("Invalid --max-output-tokens '{raw}' (expected integer or 'auto')")
    })?;
    ensure!(
        (reach_core::types::MIN_MAX_OUTPUT_TOKENS..=reach_core::types::MAX_MAX_OUTPUT_TOKENS)
            .contains(&val),
        "Invalid --max-output-tokens {val} (expected {}..={})",
        reach_core::types::MIN_MAX_OUTPUT_TOKENS,
        reach_core::types::MAX_MAX_OUTPUT_TOKENS
    );
    Ok(Some(val))
}

pub(crate) fn parse_cli_default_cwd(raw: &str) -> Result<Option<PathBuf>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("clear")
    {
        return Ok(None);
    }
    ensure!(
        !trimmed.contains('\0'),
        "Invalid --default-cwd: contains null byte"
    );
    let path = PathBuf::from(trimmed);
    ensure!(
        path.is_absolute(),
        "Invalid --default-cwd '{raw}' (expected an absolute path, 'auto', or 'clear')"
    );
    Ok(Some(path))
}

pub(crate) fn resolve_home_and_config_path(
    cli_home: Option<&std::path::Path>,
    cli_config: Option<&std::path::Path>,
) -> Result<(ReachHome, PathBuf)> {
    ReachHome::resolve(cli_home, cli_config)
}

pub(crate) fn load_and_validate_config(
    cli_home: Option<&std::path::Path>,
    cli_config: Option<&std::path::Path>,
) -> Result<(ReachHome, PathBuf, Config)> {
    let (home, raw_config_path) = resolve_home_and_config_path(cli_home, cli_config)?;
    let config_path = std::fs::canonicalize(&raw_config_path).with_context(|| {
        format!(
            "Cannot find config at {} (run `reach init` first or pass --home / --config)",
            raw_config_path.display()
        )
    })?;
    let mut config: Config = serde_json::from_slice(&std::fs::read(&config_path)?)
        .with_context(|| format!("Invalid v4 config JSON in {}", config_path.display()))?;
    config.bind_home(&home);
    config.config_file = config_path.clone();
    config.validate()?;
    Ok((home, config_path, config))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bare_reach_requires_subcommand_and_prints_help() {
        let err = Args::try_parse_from(["reach"]).err().expect("must fail");
        assert_eq!(
            err.kind(),
            clap::error::ErrorKind::DisplayHelpOnMissingArgumentOrSubcommand
        );
    }

    #[test]
    fn parse_ttl_duration_supports_s_m_h_d_and_bounds() {
        assert_eq!(parse_ttl_duration("30s").expect("30s"), 30);
        assert_eq!(parse_ttl_duration("15m").expect("15m"), 900);
        assert_eq!(parse_ttl_duration("1h").expect("1h"), 3600);
        assert_eq!(parse_ttl_duration("24h").expect("24h"), 86_400);
        assert_eq!(parse_ttl_duration("30d").expect("30d"), 2_592_000);
        assert!(parse_ttl_duration("5s").is_err());
        assert!(parse_ttl_duration("10w").is_err());
        assert!(parse_ttl_duration("").is_err());
    }

    #[test]
    fn parses_global_home_and_new_subcommands() {
        let up =
            Args::try_parse_from(["reach", "-H", "/tmp/rhome", "up", "--core-only"]).expect("up");
        assert_eq!(up.home, Some(PathBuf::from("/tmp/rhome")));
        assert!(matches!(
            up.command,
            Command::Up {
                foreground: false,
                core_only: true
            }
        ));

        let tray = Args::try_parse_from(["reach", "tray", "--background"]).expect("tray");
        assert!(matches!(tray.command, Command::Tray { background: true }));

        let upgrade = Args::try_parse_from([
            "reach",
            "upgrade",
            "--version",
            "v4.0.1",
            "--core-only",
            "--no-restart",
        ])
        .expect("upgrade");
        assert!(matches!(
            upgrade.command,
            Command::Upgrade {
                version: Some(_),
                core_only: true,
                no_restart: true,
                ..
            }
        ));

        let rb = Args::try_parse_from(["reach", "rollback", "--core-only", "--no-restart"])
            .expect("rollback");
        assert!(matches!(
            rb.command,
            Command::Rollback {
                core_only: true,
                no_restart: true,
                install_dir: None,
            }
        ));

        let tok = Args::try_parse_from([
            "reach",
            "token",
            "issue",
            "--principal",
            "alice",
            "--preset",
            "write",
            "--ttl",
            "24h",
        ])
        .expect("token issue");
        match tok.command {
            Command::Token { command } => assert!(matches!(
                *command,
                TokenCommand::Issue {
                    preset: Some(ScopePreset::Write),
                    ttl: Some(_),
                    ..
                }
            )),
            _ => panic!("expected token command"),
        }

        let tel_sum = Args::try_parse_from([
            "reach",
            "telemetry",
            "summary",
            "--version",
            "0.5.0",
            "--compare",
            "0.4.13..0.5.0",
            "--days",
            "7",
        ])
        .expect("telemetry summary");
        assert!(matches!(
            tel_sum.command,
            Command::Telemetry {
                command: TelemetryCommand::Summary {
                    version: Some(_),
                    compare: Some(_),
                    days: Some(7),
                }
            }
        ));

        let tel_clr =
            Args::try_parse_from(["reach", "telemetry", "clear"]).expect("telemetry clear");
        assert!(matches!(
            tel_clr.command,
            Command::Telemetry {
                command: TelemetryCommand::Clear
            }
        ));

        // Legacy `doctor`, `token roots`, and `--js-engine` are rejected.
        assert!(Args::try_parse_from(["reach", "doctor"]).is_err());
        assert!(Args::try_parse_from(["reach", "token", "roots", "id1"]).is_err());
        assert!(Args::try_parse_from(["reach", "serve", "--js-engine", "v8"]).is_err());
    }
}
