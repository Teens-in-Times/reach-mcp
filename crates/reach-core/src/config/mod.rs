//! Zero-baggage Two-Tier v4 configuration and `REACH_HOME` layout (L0).
mod home;

pub use home::{ENV_REACH_HOME, PORTABLE_MARKER, ReachHome};

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use std::{
    net::{Ipv4Addr, SocketAddr, SocketAddrV4},
    path::PathBuf,
    sync::LazyLock,
};

pub use crate::{
    operation::dialect::{DialectKind, DialectSetting},
    types::{
        DEFAULT_MAX_OUTPUT_TOKENS, Durability, ExecLimits, PromptMode, PromptStyle, ShellKind,
        TelemetryMode, ToolSurface,
    },
};

pub const DEFAULT_LISTEN: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42373));
pub const DEFAULT_ADMIN_LISTEN: SocketAddr =
    SocketAddr::V4(SocketAddrV4::new(Ipv4Addr::LOCALHOST, 42374));

fn default_listen() -> SocketAddr {
    DEFAULT_LISTEN
}

fn default_admin_listen() -> Option<SocketAddr> {
    Some(DEFAULT_ADMIN_LISTEN)
}

impl ShellKind {
    /// Resolve `Auto` to a concrete shell installed on this host.
    pub fn resolve(self) -> Self {
        if self != Self::Auto {
            return self;
        }
        #[cfg(windows)]
        {
            let detected = crate::config::detected_shells();
            if detected.pwsh {
                Self::Pwsh
            } else if detected.powershell {
                Self::Powershell
            } else {
                Self::Cmd
            }
        }
        #[cfg(not(windows))]
        {
            Self::Bash
        }
    }
}

#[derive(Clone, Debug)]
pub struct DetectedShells {
    pub pwsh: bool,
    pub powershell: bool,
    pub cmd: bool,
    pub pwsh_path: Option<PathBuf>,
    pub powershell_path: Option<PathBuf>,
    pub cmd_path: Option<PathBuf>,
    pub bash_path: Option<PathBuf>,
}

impl DetectedShells {
    pub fn names(&self) -> Vec<&'static str> {
        let mut out = Vec::new();
        if self.pwsh {
            out.push("pwsh");
        }
        if self.powershell {
            out.push("powershell");
        }
        if self.cmd {
            out.push("cmd");
        }
        if self.bash_path.is_some() {
            out.push("bash");
        }
        out
    }
}

#[cfg(windows)]
fn is_wsl_bash_stub(path: &std::path::Path) -> bool {
    let lower = path.to_string_lossy().to_ascii_lowercase();
    lower.contains("\\windows\\system32\\bash.exe")
        || lower.contains("\\windows\\sysnative\\bash.exe")
        || lower.contains("\\windows\\syswow64\\bash.exe")
        || lower.contains("\\windowsapps\\bash.exe")
}

#[cfg(windows)]
fn find_existing_relative(base: &std::path::Path, rels: &[&str]) -> Option<PathBuf> {
    rels.iter().map(|rel| base.join(rel)).find(|p| p.is_file())
}

#[cfg(windows)]
fn detect_windows_bash() -> Option<PathBuf> {
    let search = std::env::var_os("PATH").unwrap_or_default();
    for dir in std::env::split_paths(&search).filter(|d| !d.as_os_str().is_empty()) {
        let candidate = dir.join("bash.exe");
        if candidate.is_file() && !is_wsl_bash_stub(&candidate) {
            return Some(candidate);
        }
    }
    for dir in std::env::split_paths(&search).filter(|d| !d.as_os_str().is_empty()) {
        if dir.join("git.exe").is_file()
            && let Some(parent) = dir.parent()
            && let Some(found) =
                find_existing_relative(parent, &["bin\\bash.exe", "usr\\bin\\bash.exe"])
        {
            return Some(found);
        }
    }
    for base in [
        std::env::var_os("ProgramFiles").map(PathBuf::from),
        std::env::var_os("ProgramFiles(x86)").map(PathBuf::from),
        std::env::var_os("LOCALAPPDATA").map(|p| PathBuf::from(p).join("Programs")),
    ]
    .into_iter()
    .flatten()
    {
        if let Some(found) =
            find_existing_relative(&base, &["Git\\bin\\bash.exe", "Git\\usr\\bin\\bash.exe"])
        {
            return Some(found);
        }
    }
    None
}

static DETECTED_SHELLS: LazyLock<DetectedShells> = LazyLock::new(|| {
    #[cfg(windows)]
    {
        use std::path::Path;
        let dummy = Path::new(".");
        let pwsh_path =
            crate::windows_pty::resolve_executable(Path::new("pwsh.exe"), dummy, None).ok();
        let powershell_path =
            crate::windows_pty::resolve_executable(Path::new("powershell.exe"), dummy, None).ok();
        let cmd_path =
            crate::windows_pty::resolve_executable(Path::new("cmd.exe"), dummy, None).ok();
        DetectedShells {
            pwsh: pwsh_path.is_some(),
            powershell: powershell_path.is_some(),
            cmd: cmd_path.is_some(),
            pwsh_path,
            powershell_path,
            cmd_path,
            bash_path: detect_windows_bash(),
        }
    }
    #[cfg(not(windows))]
    {
        let bash_path = std::env::var_os("PATH")
            .and_then(|p| {
                std::env::split_paths(&p)
                    .filter(|d| !d.as_os_str().is_empty())
                    .map(|d| d.join("bash"))
                    .find(|c| c.is_file())
            })
            .or_else(|| {
                let p = PathBuf::from("/bin/bash");
                p.is_file().then_some(p)
            });
        DetectedShells {
            pwsh: false,
            powershell: false,
            cmd: false,
            pwsh_path: None,
            powershell_path: None,
            cmd_path: None,
            bash_path,
        }
    }
});

pub fn detected_shells() -> &'static DetectedShells {
    &DETECTED_SHELLS
}

/// Reach v4 server configuration (`config.json`).
///
/// All runtime file paths (`credentials.json`, `state/`, `login-tickets.json`,
/// `connect-status.json`) are derived from `REACH_HOME` and never serialized into JSON.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    #[serde(default = "default_listen")]
    pub listen: SocketAddr,
    /// Optional local-only admin UI listener. Defaults to `127.0.0.1:42374`; explicit `null` disables.
    #[serde(default = "default_admin_listen")]
    pub admin_listen: Option<SocketAddr>,
    pub default_cwd: PathBuf,
    #[serde(default)]
    pub shell: ShellKind,
    #[serde(default)]
    pub mode: PromptMode,
    #[serde(default)]
    pub tool_surface: ToolSurface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_label: Option<String>,
    /// Additional Host header hostnames/IPs allowed beyond loopback (e.g. behind a reverse proxy).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default)]
    pub protected_paths: Vec<PathBuf>,
    #[serde(default, skip_serializing_if = "AdvancedConfig::is_default")]
    pub advanced: AdvancedConfig,

    // Non-serialized derived runtime paths populated via `bind_home` / `for_home`.
    #[serde(skip)]
    pub home_dir: PathBuf,
    #[serde(skip)]
    pub auth_file: PathBuf,
    #[serde(skip)]
    pub state_dir: PathBuf,
    #[serde(skip)]
    pub tickets_file: PathBuf,
    #[serde(skip)]
    pub config_file: PathBuf,
}

fn strip_ipv6_brackets(host: &str) -> &str {
    host.strip_prefix('[')
        .and_then(|s| s.strip_suffix(']'))
        .unwrap_or(host)
}

fn non_empty_host_label(raw: &str) -> Option<String> {
    let clean = crate::util::sanitize_host_label(raw);
    (!clean.is_empty()).then_some(clean)
}

impl Config {
    /// Construct a minimal v4 `Config` bound to `home` with sensible defaults.
    pub fn for_home(home: &ReachHome, default_cwd: PathBuf) -> Self {
        let mut cfg = Self {
            listen: DEFAULT_LISTEN,
            admin_listen: Some(DEFAULT_ADMIN_LISTEN),
            default_cwd,
            shell: ShellKind::Auto,
            mode: PromptMode::Code,
            tool_surface: ToolSurface::Split,
            host_label: None,
            allowed_hosts: Vec::new(),
            protected_paths: Vec::new(),
            advanced: AdvancedConfig::default(),
            home_dir: PathBuf::new(),
            auth_file: PathBuf::new(),
            state_dir: PathBuf::new(),
            tickets_file: PathBuf::new(),
            config_file: PathBuf::new(),
        };
        cfg.bind_home(home);
        cfg
    }

    /// Populate all non-serialized runtime paths from `home`.
    pub fn bind_home(&mut self, home: &ReachHome) {
        self.home_dir = home.root().to_path_buf();
        self.auth_file = home.credentials_file();
        self.state_dir = home.state_dir();
        self.tickets_file = home.login_tickets_file();
        self.config_file = home.config_file();
    }

    pub fn with_home(mut self, home: &ReachHome) -> Self {
        self.bind_home(home);
        self
    }

    pub fn home(&self) -> ReachHome {
        ReachHome::new(self.home_dir.clone())
    }

    pub fn exec_limits(&self) -> ExecLimits {
        self.advanced.exec_limits()
    }

    /// Resolve effective local telemetry mode, honoring `REACH_TELEMETRY` highest-precedence override.
    pub fn effective_telemetry_mode(&self) -> TelemetryMode {
        crate::types::resolve_effective_telemetry_mode(self.advanced.telemetry)
    }

    pub fn connect_status_file(&self) -> PathBuf {
        self.state_dir.join("connect-status.json")
    }

    /// Resolve effective prompt mode with 3-tier precedence:
    /// per-request (`X-Reach-Mode` / `?mode=`) > per-credential (`Credential.mode`) > server `Config.mode`.
    pub fn resolve_prompt_mode(
        &self,
        request_mode: Option<PromptMode>,
        credential_mode: Option<PromptMode>,
    ) -> PromptMode {
        request_mode.or(credential_mode).unwrap_or(self.mode)
    }

    /// Resolve effective tool surface with 3-tier precedence:
    /// per-request (`X-Reach-Surface` / `?surface=`) > per-credential (`Credential.surface`) > server `Config.tool_surface`.
    pub fn resolve_tool_surface(
        &self,
        request_surface: Option<ToolSurface>,
        credential_surface: Option<ToolSurface>,
    ) -> ToolSurface {
        request_surface
            .or(credential_surface)
            .unwrap_or(self.tool_surface)
    }

    /// Resolve effective prompt style with 3-tier precedence:
    /// per-request (`X-Reach-Prompt-Style` / `?prompt_style=`) > per-credential (`Credential.prompt_style`) > server `Config.advanced.prompt_style`.
    pub fn resolve_prompt_style(
        &self,
        request_style: Option<PromptStyle>,
        credential_style: Option<PromptStyle>,
    ) -> PromptStyle {
        request_style
            .or(credential_style)
            .unwrap_or(self.advanced.prompt_style)
    }

    /// Resolve the configured `DialectSetting` across request > credential > `Config.advanced.dialect`.
    pub fn resolve_dialect_setting(
        &self,
        request_dialect: Option<DialectSetting>,
        credential_dialect: Option<DialectSetting>,
    ) -> DialectSetting {
        request_dialect
            .or(credential_dialect)
            .unwrap_or(self.advanced.dialect)
    }

    /// Human-readable host identifier displayed in `Remote` prompt mode.
    pub fn effective_host_label(&self) -> String {
        if let Some(label) = self.host_label.as_deref().and_then(non_empty_host_label) {
            return label;
        }
        #[cfg(windows)]
        if let Ok(name) = std::env::var("COMPUTERNAME")
            && let Some(label) = non_empty_host_label(&name)
        {
            return label;
        }
        if let Ok(name) = std::env::var("HOSTNAME")
            && let Some(label) = non_empty_host_label(&name)
        {
            return label;
        }
        #[cfg(unix)]
        if let Ok(name) = std::fs::read_to_string("/etc/hostname")
            && let Some(label) = non_empty_host_label(&name)
        {
            return label;
        }
        std::env::consts::OS.to_owned()
    }

    /// Check whether a parsed HTTP `Host` authority host (with optional `[...]` around IPv6)
    /// is permitted: always allows loopback (`localhost`, `127.0.0.1`, `::1`), plus any exact
    /// case-insensitive match in `allowed_hosts` (or canonical IPv6 equality).
    pub fn is_allowed_host(&self, raw_host: &str) -> bool {
        let bare = strip_ipv6_brackets(raw_host);
        let parsed_v6 = bare.parse::<std::net::Ipv6Addr>().ok();
        if bare.eq_ignore_ascii_case("localhost")
            || bare == "127.0.0.1"
            || parsed_v6.is_some_and(|ip| ip.is_loopback())
        {
            return true;
        }
        self.allowed_hosts.iter().any(|allowed| {
            bare.eq_ignore_ascii_case(allowed)
                || parsed_v6
                    .is_some_and(|ip| allowed.parse::<std::net::Ipv6Addr>().is_ok_and(|a| a == ip))
        })
    }

    /// Validate JSON schema fields and bounds without touching `credentials.json`.
    pub fn validate_schema(&self) -> Result<()> {
        validate_schema(self)
    }

    /// Full runtime validation (schema + derived paths + credential store).
    pub fn validate(&self) -> Result<()> {
        validate_full(self)
    }
}

pub const DEFAULT_REQUESTS_PER_MINUTE: u32 = 600;
pub const MIN_REQUESTS_PER_MINUTE: u32 = 10;
pub const MAX_REQUESTS_PER_MINUTE: u32 = 10_000;
pub const DEFAULT_TERMINAL_IDLE_S: u64 = 1800;
pub const MIN_TERMINAL_IDLE_S: u64 = 10;
pub const DEFAULT_MAX_PROCESSES: u32 = 256;

fn default_requests_per_minute() -> u32 {
    DEFAULT_REQUESTS_PER_MINUTE
}

fn default_max_output_tokens() -> usize {
    DEFAULT_MAX_OUTPUT_TOKENS
}

fn default_terminal_idle_s() -> u64 {
    DEFAULT_TERMINAL_IDLE_S
}

fn default_max_processes() -> u32 {
    DEFAULT_MAX_PROCESSES
}

fn default_protect_sensitive_paths() -> bool {
    true
}

/// Optional `advanced` tuning section in v4 `config.json`.
/// Omitted during serialization when all fields equal their defaults.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct AdvancedConfig {
    #[serde(default = "default_requests_per_minute")]
    pub requests_per_minute: u32,
    #[serde(default = "default_max_output_tokens")]
    pub default_max_output_tokens: usize,
    #[serde(default = "default_terminal_idle_s")]
    pub terminal_idle_s: u64,
    #[serde(default = "default_max_processes")]
    pub max_processes: u32,
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    #[serde(default)]
    pub durability: Durability,
    #[serde(default = "default_protect_sensitive_paths")]
    pub protect_sensitive_paths: bool,
    #[serde(default)]
    pub protect_sensitive_reads: bool,
    #[serde(default)]
    pub redact_secrets: bool,
    #[serde(default, skip_serializing_if = "TelemetryMode::is_default")]
    pub telemetry: TelemetryMode,
    #[serde(default, skip_serializing_if = "DialectSetting::is_auto")]
    pub dialect: DialectSetting,
    #[serde(default, skip_serializing_if = "PromptStyle::is_guided")]
    pub prompt_style: PromptStyle,
}

impl Default for AdvancedConfig {
    fn default() -> Self {
        Self {
            requests_per_minute: DEFAULT_REQUESTS_PER_MINUTE,
            default_max_output_tokens: DEFAULT_MAX_OUTPUT_TOKENS,
            terminal_idle_s: DEFAULT_TERMINAL_IDLE_S,
            max_processes: DEFAULT_MAX_PROCESSES,
            max_memory_mb: None,
            durability: Durability::Balanced,
            protect_sensitive_paths: true,
            protect_sensitive_reads: false,
            redact_secrets: false,
            telemetry: TelemetryMode::Local,
            dialect: DialectSetting::Auto,
            prompt_style: PromptStyle::Guided,
        }
    }
}

impl AdvancedConfig {
    pub fn is_default(&self) -> bool {
        self == &Self::default()
    }

    pub fn exec_limits(&self) -> ExecLimits {
        ExecLimits {
            max_processes: self.max_processes,
            max_memory_mb: self.max_memory_mb,
            terminal_idle_s: self.terminal_idle_s,
        }
    }
}

fn is_valid_allowed_host(entry: &str) -> bool {
    if entry.is_empty() || entry.len() > 253 {
        return false;
    }
    if entry.contains(':') {
        return entry.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if entry.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // Strict DNS hostname validation: dot-separated ASCII alphanumeric/hyphen labels,
    // no empty labels (blocks leading/trailing dots) and no leading/trailing hyphens.
    entry.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validate all JSON schema fields and bounds without touching `credentials.json`.
fn validate_schema(cfg: &Config) -> Result<()> {
    ensure!(cfg.listen.port() > 0, "Listener port must be positive");
    ensure!(
        cfg.listen.ip().is_loopback(),
        "Listener must be loopback; use reach-connect or a separately authenticated TLS gateway"
    );
    if let Some(admin_listen) = cfg.admin_listen {
        ensure!(
            admin_listen.port() > 0,
            "Admin listener port must be positive"
        );
        ensure!(
            admin_listen.ip().is_loopback() && admin_listen != cfg.listen,
            "Admin must use a separate loopback listener"
        );
    }
    ensure!(
        cfg.default_cwd.is_absolute() && cfg.default_cwd.is_dir(),
        "default_cwd must be an existing absolute directory"
    );
    for p in &cfg.protected_paths {
        ensure!(
            p.is_absolute(),
            "protected_paths entry must be absolute: {}",
            p.display()
        );
    }
    if let Some(label) = &cfg.host_label {
        let trimmed = label.trim();
        ensure!(
            !trimmed.is_empty()
                && trimmed.chars().count() <= 64
                && trimmed.chars().all(|c| !c.is_control() && c != '`'),
            "host_label must be 1..=64 printable characters without backticks or control characters"
        );
    }
    for host in &cfg.allowed_hosts {
        ensure!(
            is_valid_allowed_host(host),
            "allowed_hosts entry must be a bare hostname or IP without whitespace, control chars, wildcards, '/', '@', or port: '{host}'"
        );
    }
    ensure!(
        (MIN_REQUESTS_PER_MINUTE..=MAX_REQUESTS_PER_MINUTE)
            .contains(&cfg.advanced.requests_per_minute),
        "advanced.requests_per_minute must be in {MIN_REQUESTS_PER_MINUTE}..={MAX_REQUESTS_PER_MINUTE}, got {}",
        cfg.advanced.requests_per_minute
    );
    let min_tok = crate::types::MIN_MAX_OUTPUT_TOKENS;
    let max_tok = crate::types::MAX_MAX_OUTPUT_TOKENS;
    ensure!(
        (min_tok..=max_tok).contains(&cfg.advanced.default_max_output_tokens),
        "advanced.default_max_output_tokens must be in {min_tok}..={max_tok}, got {}",
        cfg.advanced.default_max_output_tokens
    );
    ensure!(
        cfg.advanced.terminal_idle_s >= MIN_TERMINAL_IDLE_S,
        "advanced.terminal_idle_s must be >= {MIN_TERMINAL_IDLE_S}, got {}",
        cfg.advanced.terminal_idle_s
    );
    Ok(())
}

/// Full runtime validation: schema bounds + derived home paths + credential store readability.
fn validate_full(cfg: &Config) -> Result<()> {
    validate_schema(cfg)?;
    ensure!(
        cfg.auth_file.is_absolute() && cfg.state_dir.is_absolute(),
        "derived auth_file and state_dir must be absolute (bind a ReachHome before validating)"
    );
    crate::auth::Store::load(&cfg.auth_file)?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn minimal_v4_config_roundtrip_omits_default_advanced() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let home = ReachHome::new(tmp.path().join("home"));
        let cfg = Config::for_home(&home, tmp.path().to_path_buf());
        let json_val = serde_json::to_value(&cfg).expect("serialize");
        assert!(json_val.get("advanced").is_none());
        assert!(json_val.get("auth_file").is_none());
        assert!(json_val.get("state_dir").is_none());
        assert!(json_val.get("home_dir").is_none());
        assert!(json_val.get("tickets_file").is_none());
        assert_eq!(json_val["listen"], "127.0.0.1:42373");
        assert_eq!(json_val["admin_listen"], "127.0.0.1:42374");
        assert_eq!(json_val["shell"], "auto");
        assert_eq!(json_val["mode"], "code");
        assert_eq!(json_val["tool_surface"], "split");

        let parsed: Config = serde_json::from_value(json_val).expect("deserialize");
        assert_eq!(parsed.listen, DEFAULT_LISTEN);
        assert_eq!(parsed.admin_listen, Some(DEFAULT_ADMIN_LISTEN));
        assert_eq!(parsed.advanced, AdvancedConfig::default());
        assert_eq!(parsed.advanced.requests_per_minute, 600);
        assert_eq!(parsed.advanced.default_max_output_tokens, 10_000);
    }

    #[test]
    fn explicit_null_admin_listen_disables_admin_and_preserves_roundtrip() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let raw = serde_json::json!({
            "default_cwd": tmp.path(),
            "admin_listen": null
        });
        let cfg: Config = serde_json::from_value(raw).expect("parse");
        assert_eq!(cfg.admin_listen, None);
        let back = serde_json::to_value(&cfg).expect("serialize");
        assert!(back.get("admin_listen").is_some_and(|v| v.is_null()));
        let reparsed: Config = serde_json::from_value(back).expect("reparse");
        assert_eq!(reparsed.admin_listen, None);
    }

    #[test]
    fn rejects_all_deleted_legacy_fields() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let legacy_cases: &[(&str, serde_json::Value)] = &[
            (
                "ssh",
                serde_json::json!({"default_cwd": tmp.path(), "ssh": {}}),
            ),
            (
                "js_engine",
                serde_json::json!({"default_cwd": tmp.path(), "js_engine": "v8"}),
            ),
            (
                "auth_file",
                serde_json::json!({"default_cwd": tmp.path(), "auth_file": "/tmp/a.json"}),
            ),
            (
                "state_dir",
                serde_json::json!({"default_cwd": tmp.path(), "state_dir": "/tmp/s"}),
            ),
            (
                "connect_status_file",
                serde_json::json!({"default_cwd": tmp.path(), "connect_status_file": "/tmp/c.json"}),
            ),
            (
                "admin_nested",
                serde_json::json!({"default_cwd": tmp.path(), "admin": {"listen": "127.0.0.1:42374", "tickets_file": "/tmp/t.json"}}),
            ),
            (
                "exec_limits",
                serde_json::json!({"default_cwd": tmp.path(), "exec_limits": {"restricted_token": true}}),
            ),
            (
                "advanced_restricted_token",
                serde_json::json!({"default_cwd": tmp.path(), "advanced": {"restricted_token": true}}),
            ),
            (
                "mode_auto",
                serde_json::json!({"default_cwd": tmp.path(), "mode": "auto"}),
            ),
            (
                "mode_local",
                serde_json::json!({"default_cwd": tmp.path(), "mode": "local"}),
            ),
            (
                "surface_inherit",
                serde_json::json!({"default_cwd": tmp.path(), "tool_surface": "inherit"}),
            ),
        ];
        for (name, payload) in legacy_cases {
            let err = serde_json::from_value::<Config>(payload.clone())
                .expect_err(&format!("expected legacy case '{name}' to be rejected"));
            assert!(!err.to_string().is_empty());
        }
    }

    #[test]
    fn advanced_config_roundtrip_and_bounds() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let raw = serde_json::json!({
            "default_cwd": tmp.path(),
            "shell": "pwsh",
            "mode": "remote",
            "tool_surface": "unified",
            "advanced": {
                "requests_per_minute": 1200,
                "default_max_output_tokens": 4096,
                "terminal_idle_s": 600,
                "max_processes": 64,
                "max_memory_mb": 2048,
                "durability": "strict",
                "protect_sensitive_paths": false
            }
        });
        let cfg: Config = serde_json::from_value(raw).expect("parse advanced");
        cfg.validate_schema().expect("valid schema");
        assert_eq!(cfg.shell, ShellKind::Pwsh);
        assert_eq!(cfg.mode, PromptMode::Remote);
        assert_eq!(cfg.tool_surface, ToolSurface::Unified);
        assert_eq!(cfg.advanced.requests_per_minute, 1200);
        assert_eq!(cfg.advanced.default_max_output_tokens, 4096);
        assert_eq!(cfg.advanced.terminal_idle_s, 600);
        assert_eq!(cfg.advanced.max_processes, 64);
        assert_eq!(cfg.advanced.max_memory_mb, Some(2048));
        assert_eq!(cfg.advanced.durability, Durability::Strict);
        assert!(!cfg.advanced.protect_sensitive_paths);

        let serialized = serde_json::to_value(&cfg).expect("serialize");
        assert!(serialized.get("advanced").is_some());

        // Bounds check
        let mut bad = cfg.clone();
        bad.advanced.requests_per_minute = 5;
        assert!(bad.validate_schema().is_err());

        let mut bad = cfg.clone();
        bad.advanced.terminal_idle_s = 5;
        assert!(bad.validate_schema().is_err());

        let mut bad = cfg;
        bad.advanced.default_max_output_tokens = 64;
        assert!(bad.validate_schema().is_err());
    }
}
