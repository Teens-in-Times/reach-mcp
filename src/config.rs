use anyhow::{Result, ensure};
use schemars::JsonSchema;
use serde::{Deserialize, Serialize};
use std::{net::SocketAddr, path::PathBuf, sync::LazyLock};

/// Which shell implements the Shell tool and default TerminalOpen.
/// `Auto` prefers `pwsh` (PowerShell 7+) on Windows, falling back to `powershell` (5.1)
/// and then `cmd`; on non-Windows it selects `bash`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ShellKind {
    #[default]
    Auto,
    Pwsh,
    Powershell,
    Cmd,
    Bash,
}
impl ShellKind {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Auto => "auto",
            Self::Pwsh => "pwsh",
            Self::Powershell => "powershell",
            Self::Cmd => "cmd",
            Self::Bash => "bash",
        }
    }
    /// Resolve `Auto` to a concrete shell installed on this host.
    pub fn resolve(self) -> Self {
        if self != Self::Auto {
            return self;
        }
        #[cfg(windows)]
        {
            let detected = detected_shells();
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

fn default_max_processes() -> u32 {
    256
}
/// Resource and privilege guardrails enforced via native Windows Job Objects / restricted tokens.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecLimits {
    /// Max concurrent processes inside one Shell/Terminal job (fork-bomb guard; 0 disables).
    #[serde(default = "default_max_processes")]
    pub max_processes: u32,
    /// Optional total memory cap in MiB for one Shell/Terminal job.
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    /// Windows: drop privileges via `CreateRestrictedToken(DISABLE_MAX_PRIVILEGE)` when spawning commands.
    #[serde(default)]
    pub restricted_token: bool,
}
impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            max_processes: default_max_processes(),
            max_memory_mb: None,
            restricted_token: false,
        }
    }
}

/// Controls `FlushFileBuffers` / `fsync` timing for task ledger, recovery journal, and file commits.
/// - `Balanced` (default): writes hit the OS kernel page cache immediately (survives `SIGKILL` /
///   process crashes with atomic temp-file + `MoveFileExW(MOVEFILE_REPLACE_EXISTING)` on Windows),
///   skipping synchronous per-write `FlushFileBuffers` / `sync_all()`.
/// - `Strict`: synchronous `sync_all()` on every durability barrier for abrupt OS power-loss safety.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum Durability {
    #[default]
    Balanced,
    Strict,
}

impl Durability {
    #[inline]
    pub fn is_strict(self) -> bool {
        matches!(self, Self::Strict)
    }
}

/// Embedded JavaScript engine for Code Mode (`Explore` / `Exec`).
/// - `QuickJs` (default): in-process QuickJS-NG with hard 64 MiB memory limit, zero subprocess/conhost
///   overhead, and sub-millisecond cold start.
/// - `V8`: isolated V8 worker subprocess pool for full V8 JIT performance on heavy compute scripts.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
pub enum JsEngine {
    #[serde(rename = "quickjs", alias = "quick-js", alias = "quick_js")]
    QuickJs,
    #[serde(rename = "v8")]
    V8,
}

#[allow(clippy::derivable_impls)]
impl Default for JsEngine {
    fn default() -> Self {
        #[cfg(feature = "js-quickjs")]
        {
            Self::QuickJs
        }
        #[cfg(all(not(feature = "js-quickjs"), feature = "js-v8"))]
        {
            Self::V8
        }
        #[cfg(not(any(feature = "js-quickjs", feature = "js-v8")))]
        {
            Self::QuickJs
        }
    }
}

impl JsEngine {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::QuickJs => "quickjs",
            Self::V8 => "v8",
        }
    }

    pub fn is_compiled(self) -> bool {
        match self {
            Self::QuickJs => cfg!(feature = "js-quickjs"),
            Self::V8 => cfg!(feature = "js-v8"),
        }
    }
}

/// Effective prompt framing sent to an MCP client during `initialize` and `tools/list`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PromptMode {
    /// Local Code Mode on the client's machine (batch multi-step JS workflows).
    #[default]
    #[serde(alias = "local")]
    Code,
    /// Remote Host Operation + Code Mode (host is NOT the client machine).
    Remote,
}

impl PromptMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Code => "code",
            Self::Remote => "remote",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "code" | "local" => Some(Self::Code),
            "remote" => Some(Self::Remote),
            _ => None,
        }
    }
}

/// Server-level default prompt mode (`config.json`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum ServerMode {
    /// `Remote` when `config.ssh` is configured, otherwise `Code`.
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

    pub fn resolve(self, has_ssh: bool) -> PromptMode {
        match self {
            Self::Auto => {
                if has_ssh {
                    PromptMode::Remote
                } else {
                    PromptMode::Code
                }
            }
            Self::Code => PromptMode::Code,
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
    pub ssh: Option<SshConfig>,
    #[serde(default = "rate")]
    pub requests_per_minute: u32,
    #[serde(default)]
    pub admin: Option<AdminConfig>,
    #[serde(default)]
    pub protected_paths: Vec<PathBuf>,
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
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub host_label: Option<String>,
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
fn rate() -> u32 {
    240
}
#[derive(Clone, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SshConfig {
    pub host: String,
    pub hostname: String,
    pub host_key_alias: String,
    pub remote_port: u16,
}
impl SshConfig {
    fn validate(&self) -> Result<()> {
        ensure!(self.remote_port > 0, "ssh.remote_port must be positive");
        for (field, value) in [
            ("ssh.host", self.host.as_str()),
            ("ssh.hostname", self.hostname.as_str()),
            ("ssh.host_key_alias", self.host_key_alias.as_str()),
        ] {
            ensure!(
                is_safe_ssh_token(value),
                "{field} must be non-empty, without whitespace/control chars or leading '-'"
            );
        }
        Ok(())
    }
}
fn is_safe_ssh_token(value: &str) -> bool {
    !value.is_empty() && !value.starts_with('-') && value.bytes().all(|b| b > 0x20 && b != 0x7f)
}

fn sanitize_host_label(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    let clean: String = trimmed
        .chars()
        .filter(|c| !c.is_control() && *c != '`')
        .take(64)
        .collect();
    let clean = clean.trim().to_owned();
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
            .unwrap_or_else(|| self.mode.resolve(self.ssh.is_some()))
    }

    /// Human-readable host identifier displayed in `Remote` prompt mode.
    pub fn effective_host_label(&self) -> String {
        if let Some(label) = self.host_label.as_deref().and_then(sanitize_host_label) {
            return label;
        }
        #[cfg(windows)]
        if let Ok(name) = std::env::var("COMPUTERNAME")
            && let Some(label) = sanitize_host_label(&name)
        {
            return label;
        }
        if let Ok(name) = std::env::var("HOSTNAME")
            && let Some(label) = sanitize_host_label(&name)
        {
            return label;
        }
        #[cfg(unix)]
        if let Ok(name) = std::fs::read_to_string("/etc/hostname")
            && let Some(label) = sanitize_host_label(&name)
        {
            return label;
        }
        std::env::consts::OS.to_owned()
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
        if let Some(tokens) = self.default_max_output_tokens {
            let min = crate::code_mode::schema::MIN_MAX_OUTPUT_TOKENS;
            let max = crate::code_mode::schema::MAX_MAX_OUTPUT_TOKENS;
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
        if let Some(ssh) = &self.ssh {
            ssh.validate()?;
        }
        ensure!(
            self.requests_per_minute > 0,
            "requests_per_minute must be positive"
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
