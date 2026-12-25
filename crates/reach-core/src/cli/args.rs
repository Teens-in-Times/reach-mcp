//! Clap CLI definitions, flag enums, and config-loading helpers.
use anyhow::{Context, Result};
use clap::{Parser, Subcommand, ValueEnum};
use reach_core::Config;
use std::path::PathBuf;

#[derive(Parser)]
#[command(version, about = "A standalone Rust remote hand for MCP clients")]
pub(crate) struct Args {
    #[arg(long, global = true)]
    pub(crate) config: Option<PathBuf>,
    #[command(subcommand)]
    pub(crate) command: Option<Command>,
}

#[derive(Clone, Copy, ValueEnum)]
pub(crate) enum JsEngineArg {
    #[value(name = "v8", alias = "quickjs", alias = "quick-js", alias = "quick_js")]
    V8,
}

impl From<JsEngineArg> for reach_core::JsEngine {
    fn from(v: JsEngineArg) -> Self {
        match v {
            JsEngineArg::V8 => reach_core::JsEngine::V8,
        }
    }
}

#[derive(Subcommand)]
pub(crate) enum Command {
    Serve {
        #[arg(long)]
        background: bool,
        /// Code Mode JavaScript engine (`v8`; legacy `quickjs` alias maps to `v8`).
        #[arg(long, value_enum)]
        js_engine: Option<JsEngineArg>,
    },
    Stop,
    Init {
        #[arg(long)]
        directory: PathBuf,
        #[arg(long)]
        cwd: PathBuf,
        #[arg(long, default_value = "127.0.0.1:42373")]
        listen: std::net::SocketAddr,
        #[arg(long, default_value = "127.0.0.1:42374")]
        admin_listen: std::net::SocketAddr,
        #[arg(long)]
        no_admin: bool,
    },
    Token {
        #[command(subcommand)]
        command: TokenCommand,
    },
    Check,
    #[command(visible_alias = "doctor")]
    Status,
    Ui {
        #[arg(long)]
        no_open: bool,
    },
    Catalog,
}

#[derive(Subcommand)]
pub(crate) enum TokenCommand {
    Issue {
        #[arg(long)]
        principal: String,
        #[arg(long, default_value = "MCP client")]
        label: String,
        #[arg(long, value_delimiter = ',', default_value = "*")]
        scopes: Vec<String>,
        #[arg(long, default_value_t = 720)]
        ttl_hours: u64,
        /// Optional short-lived TTL in seconds (10..=315360000); overrides `--ttl-hours` when set.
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
        /// Client prompt mode override: `auto` (default), `code` (alias `local`), or `remote`.
        #[arg(long = "mode")]
        mode: Option<String>,
        /// Client tool surface override: `auto`/`inherit` (default), `split` (4-tool), or `unified` (3-tool).
        #[arg(long = "surface")]
        surface: Option<String>,
        /// Credential default working directory override (`<absolute path>`, `auto`, or `clear`).
        #[arg(long = "default-cwd")]
        default_cwd: Option<String>,
    },
    List,
    Revoke {
        id: String,
    },
    #[command(visible_alias = "update")]
    Roots {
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
        /// Update client tool surface override (`auto`, `inherit`, `split`, or `unified`).
        #[arg(long = "surface")]
        surface: Option<String>,
        /// Update credential default working directory (`<absolute path>`, `auto`, or `clear`).
        #[arg(long = "default-cwd")]
        default_cwd: Option<String>,
    },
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
        .with_context(|| format!("Invalid --mode '{raw}' (expected auto, code, local, or remote)"))
}

pub(crate) fn parse_cli_tool_surface(raw: &str) -> Result<Option<reach_core::types::ToolSurface>> {
    let trimmed = raw.trim();
    if trimmed.eq_ignore_ascii_case("auto") || trimmed.eq_ignore_ascii_case("inherit") {
        return Ok(None);
    }
    reach_core::types::ToolSurface::parse(trimmed)
        .map(Some)
        .with_context(|| {
            format!("Invalid --surface '{raw}' (expected auto, inherit, split, or unified)")
        })
}

pub(crate) fn parse_cli_default_cwd(raw: &str) -> Result<Option<PathBuf>> {
    let trimmed = raw.trim();
    if trimmed.is_empty()
        || trimmed.eq_ignore_ascii_case("auto")
        || trimmed.eq_ignore_ascii_case("clear")
    {
        return Ok(None);
    }
    anyhow::ensure!(
        !trimmed.contains('\0'),
        "Invalid --default-cwd: contains null byte"
    );
    let path = PathBuf::from(trimmed);
    anyhow::ensure!(
        path.is_absolute(),
        "Invalid --default-cwd '{raw}' (expected an absolute path, 'auto', or 'clear')"
    );
    Ok(Some(path))
}

pub(crate) fn load_and_validate_config(
    raw_config_path: Option<PathBuf>,
    command: &Command,
) -> Result<(PathBuf, Config)> {
    let raw_config_path = raw_config_path.context("--config is required")?;
    let config_path = std::fs::canonicalize(&raw_config_path)
        .with_context(|| format!("Cannot resolve config path {}", raw_config_path.display()))?;
    let mut config: Config = serde_json::from_slice(&std::fs::read(&config_path)?)?;
    config.warn_if_legacy_ssh();
    config.protected_paths.push(config_path.clone());
    if let Command::Serve {
        js_engine: Some(eng),
        ..
    } = command
    {
        config.js_engine = (*eng).into();
    }
    let require_compiled_js = matches!(command, Command::Serve { .. } | Command::Check);
    config.validate_with_options(require_compiled_js)?;
    Ok((config_path, config))
}
