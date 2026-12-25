use anyhow::{Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, sync::LazyLock};

pub use crate::types::{Durability, ExecLimits, JsEngine, PromptMode, ShellKind, ToolSurface};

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
    // 1. Prefer an explicit non-WSL bash.exe on PATH (e.g. Git Bash / MSYS2).
    for dir in std::env::split_paths(&search).filter(|d| !d.as_os_str().is_empty()) {
        let candidate = dir.join("bash.exe");
        if candidate.is_file() && !is_wsl_bash_stub(&candidate) {
            return Some(candidate);
        }
    }
    // 2. Derive Git Bash from git.exe on PATH (e.g. Git/cmd/git.exe -> Git/bin/bash.exe).
    for dir in std::env::split_paths(&search).filter(|d| !d.as_os_str().is_empty()) {
        if dir.join("git.exe").is_file()
            && let Some(parent) = dir.parent()
            && let Some(found) =
                find_existing_relative(parent, &["bin\\bash.exe", "usr\\bin\\bash.exe"])
        {
            return Some(found);
        }
    }
    // 3. Common standard Git for Windows installation paths.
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
        let dummy = std::path::Path::new(".");
        let pwsh_path =
            crate::windows_pty::resolve_executable(std::path::Path::new("pwsh.exe"), dummy, None)
                .ok();
        let powershell_path = crate::windows_pty::resolve_executable(
            std::path::Path::new("powershell.exe"),
            dummy,
            None,
        )
        .ok();
        let cmd_path =
            crate::windows_pty::resolve_executable(std::path::Path::new("cmd.exe"), dummy, None)
                .ok();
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

/// Server-level default prompt mode (`config.json`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerMode {
    /// Defaults to `Code` (pure-local mode); remote clients override per-credential or per-request.
    #[default]
    Auto,
    #[serde(alias = "local")]
    Code,
    Remote,
}

impl ServerMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Code => "code",
            Self::Remote => "remote",
        }
    }

    pub fn resolve(self) -> PromptMode {
        match self {
            Self::Auto | Self::Code => PromptMode::Code,
            Self::Remote => PromptMode::Remote,
        }
    }
}

#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub listen: SocketAddr,
    pub auth_file: PathBuf,
    pub default_cwd: PathBuf,
    pub state_dir: PathBuf,
    /// Legacy deprecated field ignored by `reach`; run `reach-connect` separately.
    #[serde(default, skip_serializing)]
    pub ssh: Option<serde_json::Value>,
    /// Additional Host header hostnames/IPs allowed beyond loopback (e.g. behind a reverse proxy).
    #[serde(default)]
    pub allowed_hosts: Vec<String>,
    #[serde(default = "rate")]
    pub requests_per_minute: u32,
    #[serde(default)]
    pub admin: Option<AdminConfig>,
    #[serde(default)]
    pub protected_paths: Vec<PathBuf>,
    /// Block mutations on sensitive paths (`.git/hooks/*`, `.ssh/id_*`) by default; set false to override.
    #[serde(default = "default_protect_sensitive_paths")]
    pub protect_sensitive_paths: bool,
    #[serde(default)]
    pub shell: ShellKind,
    #[serde(default)]
    pub exec_limits: ExecLimits,
    #[serde(default)]
    pub durability: Durability,
    #[serde(default)]
    pub js_engine: JsEngine,
    #[serde(default)]
    pub default_max_output_tokens: Option<usize>,
    #[serde(default)]
    pub mode: ServerMode,
    #[serde(default)]
    pub tool_surface: ToolSurface,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_label: Option<String>,
    /// Optional path to `reach-connect` status snapshot JSON (auto-probes `state_dir/connect-status.json` when omitted).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connect_status_file: Option<PathBuf>,
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AdminConfig {
    pub listen: SocketAddr,
    pub tickets_file: PathBuf,
}
impl AdminConfig {
    fn validate(&self, main_listen: SocketAddr) -> Result<()> {
        ensure!(
            self.listen.port() > 0,
            "Admin listener port must be positive"
        );
        ensure!(
            self.listen.ip().is_loopback() && self.listen != main_listen,
            "Admin must use a separate loopback listener"
        );
        ensure!(
            self.tickets_file.is_absolute(),
            "Admin tickets_file must be absolute"
        );
        Ok(())
    }
}
fn default_protect_sensitive_paths() -> bool {
    true
}

fn rate() -> u32 {
    240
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
    /// Resolve effective prompt mode with 3-tier precedence:
    /// per-request (`X-Reach-Mode` / `?mode=`) > per-credential (`Credential.mode`) > server `Config.mode`.
    pub fn resolve_prompt_mode(
        &self,
        request_mode: Option<PromptMode>,
        credential_mode: Option<PromptMode>,
    ) -> PromptMode {
        request_mode
            .or(credential_mode)
            .unwrap_or_else(|| self.mode.resolve())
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

    /// Emit a single migration notice on stderr if a legacy non-null `ssh` block is present.
    pub fn warn_if_legacy_ssh(&self) {
        if self.ssh.as_ref().is_some_and(|v| !v.is_null()) {
            eprintln!(
                "Warning: legacy 'ssh' block in config.json is ignored by reach; run 'reach-connect' separately."
            );
        }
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

    pub fn validate(&self) -> Result<()> {
        self.validate_with_options(true)
    }

    pub fn validate_with_options(&self, require_compiled_js_engine: bool) -> Result<()> {
        ensure!(self.listen.port() > 0, "Listener port must be positive");
        if let Some(admin) = &self.admin {
            admin.validate(self.listen)?;
        }
        ensure!(
            self.listen.ip().is_loopback(),
            "Listener must be loopback; use SSH or a separately authenticated TLS gateway"
        );
        ensure!(
            self.auth_file.is_absolute() && self.state_dir.is_absolute(),
            "auth_file and state_dir must be absolute"
        );
        ensure!(
            self.default_cwd.is_absolute() && self.default_cwd.is_dir(),
            "default_cwd must be an existing absolute directory"
        );
        for p in &self.protected_paths {
            ensure!(
                p.is_absolute(),
                "protected_paths entry must be absolute: {}",
                p.display()
            );
        }
        if let Some(p) = &self.connect_status_file {
            ensure!(
                p.is_absolute(),
                "connect_status_file must be absolute: {}",
                p.display()
            );
        }
        if let Some(tokens) = self.default_max_output_tokens {
            let min = crate::types::MIN_MAX_OUTPUT_TOKENS;
            let max = crate::types::MAX_MAX_OUTPUT_TOKENS;
            anyhow::ensure!(
                (min..=max).contains(&tokens),
                "default_max_output_tokens must be in {min}..={max}, got {tokens}"
            );
        }
        if let Some(label) = &self.host_label {
            let trimmed = label.trim();
            ensure!(
                !trimmed.is_empty()
                    && trimmed.chars().count() <= 64
                    && trimmed.chars().all(|c| !c.is_control() && c != '`'),
                "host_label must be 1..=64 printable characters without backticks or control characters"
            );
        }
        for host in &self.allowed_hosts {
            ensure!(
                is_valid_allowed_host(host),
                "allowed_hosts entry must be a bare hostname or IP without whitespace, control chars, wildcards, '/', '@', or port: '{host}'"
            );
        }
        ensure!(
            (1..=60_000).contains(&self.requests_per_minute),
            "requests_per_minute must be in 1..=60000"
        );
        if require_compiled_js_engine {
            ensure!(
                self.js_engine.is_compiled(),
                "JS engine '{}' is not enabled in this build; rebuild with matching Cargo feature or select another --js-engine",
                self.js_engine.as_str()
            );
        }
        crate::auth::Store::load(&self.auth_file)?;
        Ok(())
    }
}
