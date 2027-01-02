//! Shared L0 leaf data types, enums, wire argument structs, and constants.
use crate::util::{hash, is_zero};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use std::{borrow::Cow, collections::BTreeMap, path::PathBuf};
use uuid::Uuid;

/// Format a persistent process UUID into the short `p_<6hex>` ID space.
pub fn format_proc_id(id: Uuid) -> String {
    let hex = id.simple().to_string();
    format!("p_{}", &hex[..6])
}

/// Parse a full `p_<uuid>` persistent process ID.
pub fn parse_proc_id(raw: &str) -> Option<Uuid> {
    raw.trim()
        .strip_prefix("p_")
        .and_then(|s| Uuid::parse_str(s).ok())
}

/// Parse either a full `p_<uuid>` or a bare UUID.
pub fn parse_proc_or_uuid(raw: &str) -> Option<Uuid> {
    let trimmed = raw.trim();
    parse_proc_id(trimmed).or_else(|| Uuid::parse_str(trimmed).ok())
}

/// Parse a persistent process ID prefix (`p_<4..32hex>` ignoring dashes/case, or bare UUID) into lowercase simple hex.
pub fn parse_proc_prefix(raw: &str) -> Option<String> {
    let trimmed = raw.trim();
    if let Some(rest) = trimmed
        .strip_prefix("p_")
        .or_else(|| trimmed.strip_prefix("P_"))
    {
        if rest.is_empty() || rest.starts_with('-') || rest.ends_with('-') || rest.contains("--") {
            return None;
        }
        let hex: String = rest
            .chars()
            .filter(|&c| c != '-')
            .map(|c| c.to_ascii_lowercase())
            .collect();
        if (4..=32).contains(&hex.len()) && hex.bytes().all(|b| b.is_ascii_hexdigit()) {
            return Some(hex);
        }
        return None;
    }
    Uuid::parse_str(trimmed)
        .ok()
        .map(|u| u.simple().to_string())
}

/// Returns true if `raw` looks like a persistent process ID (`p_<4..32hex>` or bare UUID), disjoint from `is_cell_id`.
pub fn is_proc_id_like(raw: &str) -> bool {
    !is_cell_id(raw) && parse_proc_prefix(raw).is_some()
}

/// Returns true if `raw` looks like a Code Mode cell ID (`c_<hex>`).
pub fn is_cell_id(raw: &str) -> bool {
    raw.trim()
        .strip_prefix("c_")
        .is_some_and(|h| !h.is_empty() && h.bytes().all(|b| b.is_ascii_hexdigit()))
}

/// Schema and decoder enforce exactly the same bounds.
#[derive(Debug, Clone, Copy, Serialize)]
#[serde(transparent)]
pub struct Number<const MIN: u64, const MAX: u64>(u64);
impl<const MIN: u64, const MAX: u64> Number<MIN, MAX> {
    pub fn new(v: u64) -> Option<Self> {
        (MIN..=MAX).contains(&v).then_some(Self(v))
    }
    pub fn get(self) -> u64 {
        self.0
    }
}
impl<'de, const MIN: u64, const MAX: u64> Deserialize<'de> for Number<MIN, MAX> {
    fn deserialize<D: Deserializer<'de>>(d: D) -> std::result::Result<Self, D::Error> {
        let n = u64::deserialize(d)?;
        if !(MIN..=MAX).contains(&n) {
            return Err(serde::de::Error::custom(format!(
                "expected integer in {MIN}..={MAX}, got {n}"
            )));
        }
        Ok(Self(n))
    }
}
impl<const MIN: u64, const MAX: u64> JsonSchema for Number<MIN, MAX> {
    fn schema_name() -> Cow<'static, str> {
        format!("Integer_{MIN}_{MAX}").into()
    }
    fn inline_schema() -> bool {
        true
    }
    fn json_schema(_: &mut SchemaGenerator) -> Schema {
        let mut map = serde_json::Map::with_capacity(3);
        map.insert(
            "type".to_owned(),
            serde_json::Value::String("integer".to_owned()),
        );
        map.insert("minimum".to_owned(), serde_json::Value::Number(MIN.into()));
        map.insert("maximum".to_owned(), serde_json::Value::Number(MAX.into()));
        Schema::from(map)
    }
}
pub type WaitMs = Number<0, 300_000>;
pub type SettleMs = Number<0, 2_000>;
pub type Limit = Number<4, 12000>;

pub const DEFAULT_MAX_OUTPUT_TOKENS: usize = 10_000;
pub const MIN_MAX_OUTPUT_TOKENS: usize = 128;
pub const MAX_MAX_OUTPUT_TOKENS: usize = 50_000;

/// Which shell implements `sh` and default `proc_open`.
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
}

fn default_max_processes() -> u32 {
    256
}
fn default_terminal_idle_s() -> u64 {
    1800
}
/// Resource guardrails enforced via native Windows Job Objects and terminal idle reaper.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ExecLimits {
    /// Max concurrent processes inside one `sh` / `proc` job (fork-bomb guard; 0 disables).
    #[serde(default = "default_max_processes")]
    pub max_processes: u32,
    /// Optional total memory cap in MiB for one `sh` / `proc` job.
    #[serde(default)]
    pub max_memory_mb: Option<u64>,
    /// Idle timeout in seconds for persistent `proc_open` terminals before auto-closing (default 1800, min 10).
    #[serde(default = "default_terminal_idle_s")]
    pub terminal_idle_s: u64,
}
impl Default for ExecLimits {
    fn default() -> Self {
        Self {
            max_processes: default_max_processes(),
            max_memory_mb: None,
            terminal_idle_s: default_terminal_idle_s(),
        }
    }
}

/// Controls `FlushFileBuffers` / `fsync` timing for task ledger, recovery journal, and file commits.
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

/// Environment variable overriding `config.json -> advanced.telemetry` with highest precedence.
pub const ENV_REACH_TELEMETRY: &str = "REACH_TELEMETRY";

/// Compile-time 7-character build Git commit SHA injected by `build.rs` (or `"unknown"`).
pub const fn reach_git_sha() -> &'static str {
    match option_env!("REACH_GIT_SHA") {
        Some(sha) if !sha.is_empty() => sha,
        _ => "unknown",
    }
}

/// Local-only telemetry persistence mode (`config.json -> advanced.telemetry`).
///
/// Reach never phones home or transmits telemetry over any network; `"local"` persists
/// privacy-preserving structural metrics to `<state_dir>/telemetry.db` and `telemetry.json`,
/// whereas `"off"` disables database creation and all telemetry disk persistence.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum TelemetryMode {
    #[default]
    Local,
    Off,
}

impl TelemetryMode {
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Local => "local",
            Self::Off => "off",
        }
    }

    pub const fn is_enabled(self) -> bool {
        matches!(self, Self::Local)
    }

    pub fn is_default(&self) -> bool {
        *self == Self::Local
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "local" | "on" | "1" | "true" | "enabled" => Some(Self::Local),
            "off" | "0" | "false" | "disabled" | "none" => Some(Self::Off),
            _ => None,
        }
    }
}

/// Pure resolver applying `REACH_TELEMETRY` highest-precedence override over `configured`.
///
/// If `REACH_TELEMETRY=off` (or `0`/`false`/`disabled`/`none`), forces [`TelemetryMode::Off`].
/// If `REACH_TELEMETRY=local` (or `on`/`1`/`true`/`enabled`), selects [`TelemetryMode::Local`].
pub fn resolve_telemetry_mode_with_env(
    configured: TelemetryMode,
    env_val: Option<&str>,
) -> TelemetryMode {
    if let Some(raw) = env_val
        && let Some(parsed) = TelemetryMode::parse(raw)
    {
        return parsed;
    }
    configured
}

/// Resolve effective [`TelemetryMode`] reading `REACH_TELEMETRY` from process environment.
pub fn resolve_effective_telemetry_mode(configured: TelemetryMode) -> TelemetryMode {
    let env_val = std::env::var(ENV_REACH_TELEMETRY).ok();
    resolve_telemetry_mode_with_env(configured, env_val.as_deref())
}

/// Returns `true` when `REACH_TELEMETRY` explicitly disables telemetry in the environment.
pub fn is_telemetry_env_forced_off() -> bool {
    std::env::var(ENV_REACH_TELEMETRY)
        .ok()
        .and_then(|v| TelemetryMode::parse(&v))
        == Some(TelemetryMode::Off)
}

/// Identified MCP coding-agent family for host-specific telemetry, output budgeting, and dialect defaults.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize,
)]
#[serde(rename_all = "snake_case")]
pub enum CodingAgentKind {
    Antigravity,
    Codex,
    ClaudeCode,
    GeminiCli,
    Cursor,
    IdeAgent, // Windsurf / Cline / Roo Code / OpenCode / VS Code Copilot / Zed
    #[default]
    Generic,
}

impl CodingAgentKind {
    pub const ALL: [Self; 7] = [
        Self::Antigravity,
        Self::Codex,
        Self::ClaudeCode,
        Self::GeminiCli,
        Self::Cursor,
        Self::IdeAgent,
        Self::Generic,
    ];

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Antigravity => "antigravity",
            Self::Codex => "codex",
            Self::ClaudeCode => "claude_code",
            Self::GeminiCli => "gemini_cli",
            Self::Cursor => "cursor",
            Self::IdeAgent => "ide_agent",
            Self::Generic => "generic",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "antigravity" => Some(Self::Antigravity),
            "codex" => Some(Self::Codex),
            "claude_code" => Some(Self::ClaudeCode),
            "gemini_cli" => Some(Self::GeminiCli),
            "cursor" => Some(Self::Cursor),
            "ide_agent" => Some(Self::IdeAgent),
            "generic" => Some(Self::Generic),
            _ => None,
        }
    }
}

fn has_ident_token(lower: &str, needle: &str) -> bool {
    lower
        .split(|c: char| !c.is_ascii_alphanumeric())
        .any(|t| t == needle)
}

/// Returns `true` when `raw` matches an Antigravity client name, title, or `User-Agent` string.
pub fn is_antigravity_agent_str(raw: &str) -> bool {
    let lower = raw.to_ascii_lowercase();
    lower.contains("antigravity") || has_ident_token(&lower, "agy")
}

/// Pure classifier mapping a single MCP client name, title, or HTTP `User-Agent` string
/// to a [`CodingAgentKind`] when recognized.
pub fn match_coding_agent_str(raw: &str) -> Option<CodingAgentKind> {
    let lower = raw.to_ascii_lowercase();
    if lower.is_empty() {
        return None;
    }
    if lower.contains("antigravity") || has_ident_token(&lower, "agy") {
        return Some(CodingAgentKind::Antigravity);
    }
    if lower.contains("openai-codex") || has_ident_token(&lower, "codex") {
        return Some(CodingAgentKind::Codex);
    }
    if lower.contains("claude-code") || has_ident_token(&lower, "claude") {
        return Some(CodingAgentKind::ClaudeCode);
    }
    if lower.contains("gemini-cli")
        || lower.contains("gemini_cli")
        || has_ident_token(&lower, "gemini")
    {
        return Some(CodingAgentKind::GeminiCli);
    }
    if has_ident_token(&lower, "cursor") {
        return Some(CodingAgentKind::Cursor);
    }
    if lower.contains("windsurf")
        || lower.contains("codeium")
        || lower.contains("opencode")
        || lower.contains("roo-code")
        || lower.contains("roo_code")
        || lower.contains("roocode")
        || lower.contains("copilot")
        || lower.contains("vscode")
        || lower.contains("vs-code")
        || lower.contains("visual studio code")
        || has_ident_token(&lower, "cline")
        || has_ident_token(&lower, "zed")
    {
        return Some(CodingAgentKind::IdeAgent);
    }
    None
}

/// Detect the [`CodingAgentKind`] from MCP `initialize` `clientInfo.name`, fallback
/// `clientInfo.title`, and optional HTTP `User-Agent` header.
pub fn detect_coding_agent_kind(
    client_name: &str,
    client_title: Option<&str>,
    user_agent: Option<&str>,
) -> CodingAgentKind {
    match_coding_agent_str(client_name)
        .or_else(|| client_title.and_then(match_coding_agent_str))
        .or_else(|| user_agent.and_then(match_coding_agent_str))
        .unwrap_or(CodingAgentKind::Generic)
}

/// Effective prompt framing sent to an MCP client during `initialize` and `tools/list`.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PromptMode {
    /// Local Code Mode on the client's machine (batch multi-step JS workflows).
    #[default]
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
            "code" => Some(Self::Code),
            "remote" => Some(Self::Remote),
            _ => None,
        }
    }
}

/// Prompt density and 1-shot orchestration guidance level, orthogonal to [`PromptMode`].
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum PromptStyle {
    /// Default high-leverage mode: Lean input-whitelist skeleton + 5 1-shot orchestration patterns.
    #[default]
    Guided,
    /// Minimal token mode: 100% input TS whitelist types, folded read-only return fields, 0 examples.
    Lean,
}

impl PromptStyle {
    pub const ALL: [Self; 2] = [Self::Guided, Self::Lean];

    pub const fn is_guided(&self) -> bool {
        matches!(self, Self::Guided)
    }

    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Guided => "guided",
            Self::Lean => "lean",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "guided" => Some(Self::Guided),
            "lean" => Some(Self::Lean),
            _ => None,
        }
    }
}

/// Exposed outer MCP tool surface (`split` 4-tool approval surface vs `unified` 3-tool YOLO surface).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ToolSurface {
    /// 4-tool approval surface: Explore (read-only) + Exec + Wait + Cancel.
    #[default]
    Split,
    /// 3-tool unified surface (recommended for YOLO/auto-approve agents): Exec + Wait + Cancel.
    Unified,
}

impl ToolSurface {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Split => "split",
            Self::Unified => "unified",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "split" => Some(Self::Split),
            "unified" => Some(Self::Unified),
            _ => None,
        }
    }
}

/// Per-credential filesystem path policy mode.
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum PathMode {
    #[default]
    All,
    Allow,
    Deny,
}

impl PathMode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::All => "all",
            Self::Allow => "allow",
            Self::Deny => "deny",
        }
    }

    pub fn parse(raw: &str) -> Option<Self> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "all" => Some(Self::All),
            "allow" => Some(Self::Allow),
            "deny" => Some(Self::Deny),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, Copy, Default, Serialize, Deserialize, schemars::JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum OutputEncoding {
    #[default]
    Text,
    Base64,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema, PartialEq, Eq)]
#[serde(tag = "state", rename_all = "snake_case", deny_unknown_fields)]
pub enum Version {
    Absent,
    Present { sha256: String },
}
impl Version {
    pub fn of(bytes: Option<&[u8]>) -> Self {
        bytes.map_or(Self::Absent, |b| Self::Present { sha256: hash(b) })
    }
}

#[derive(Debug, Serialize)]
pub struct Backend {
    pub implementation: String,
    pub available: bool,
    pub alternate_screen: bool,
    pub process_tree_owned_before_start: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct OutlineSymbol {
    pub kind: String,
    pub name: String,
    pub start_line: usize,
    pub end_line: usize,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub signature: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub depth: usize,
}

pub fn format_mode_tag(mode: PromptMode, host_label: Option<&str>, client_phrase: &str) -> String {
    match mode {
        PromptMode::Code => "local Code Mode".to_owned(),
        PromptMode::Remote => {
            match host_label
                .map(crate::util::sanitize_host_label)
                .filter(|s| !s.is_empty())
            {
                Some(label) => format!("remote host `{label}`, {client_phrase}"),
                None => format!("remote host, {client_phrase}"),
            }
        }
    }
}

#[derive(Debug, Clone, Copy, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResizeSpec {
    pub cols: Number<10, 240>,
    pub rows: Number<2, 120>,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcOpenArgs {
    /// When false (default), launch a piped persistent process (daemons/servers/long builds).
    /// When true, launch an interactive PTY (REPLs/TUIs/prompts).
    #[serde(default)]
    pub pty: bool,
    /// Optional shell command string (interpreted by default/selected shell).
    #[serde(default)]
    pub command: Option<String>,
    /// Optional direct executable argv (`[program, ...args]`); mutually exclusive with `command`.
    #[serde(default)]
    pub argv: Option<Vec<String>>,
    /// Optional working directory for the spawned process.
    #[serde(default)]
    pub cwd: Option<PathBuf>,
    /// Extra environment variables merged into the sanitized process environment.
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    /// Optional shell override (`pwsh`, `powershell`, `cmd`, `bash`) when using `command` or default PTY shell.
    #[serde(default)]
    pub shell: Option<ShellKind>,
    /// Initial PTY viewport height in rows (2..=120, default 24).
    #[serde(default)]
    pub rows: Option<Number<2, 120>>,
    /// Initial PTY viewport width in columns (10..=240, default 80).
    #[serde(default)]
    pub cols: Option<Number<10, 240>>,
    /// Optional caller-generated retry ID. Reusing it never spawns a second process.
    #[serde(default)]
    pub operation_id: Option<Uuid>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Screen,
    Stream,
    Both,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcReadArgs {
    /// Persistent process ID (`p_<uuid>`).
    pub id: String,
    /// Maximum wait duration in ms before returning current output/state (0..=300000; 0 polls immediately).
    #[serde(default)]
    pub wait_ms: Option<WaitMs>,
    /// Output view: `"screen"` (default for `pty: true`), `"stream"` (default for `pty: false`), or `"both"`.
    #[serde(default)]
    pub view: Option<View>,
    /// Stream byte offset. Omit to continue incrementally from the last read/send cursor; pass 0 to replay from start.
    #[serde(default)]
    pub cursor: Option<u64>,
    /// Return `screen: undefined` if the PTY screen version still equals `since_screen`.
    #[serde(default)]
    pub since_screen: Option<String>,
    /// Require a specific screen version while paging; a changed screen returns conflict.
    #[serde(default)]
    pub expected_screen: Option<String>,
    /// 0-based top viewport row when slicing a PTY screen snapshot (0..=119).
    #[serde(default)]
    pub start_row: Option<Number<0, 119>>,
    /// Number of viewport rows to return when slicing a PTY screen snapshot (1..=120).
    #[serde(default)]
    pub rows: Option<Number<1, 120>>,
    /// Include up to N lines of scrollback history above the active viewport (PTY main screen only).
    #[serde(default)]
    pub scrollback: Option<Number<1, 500>>,
    /// Maximum stream bytes to return per call (default 12000).
    #[serde(default)]
    pub limit: Option<Limit>,
    /// Stream output encoding: `text` (default UTF-8 plaintext) or `base64`.
    #[serde(default)]
    pub encoding: OutputEncoding,
    /// Quiet-window coalescing delay in ms, 0..=2000; defaults to 50ms for pty:true, 0ms for pty:false; pass 0 to disable.
    #[serde(default)]
    pub settle_ms: Option<SettleMs>,
    /// Stop waiting early when matched: `"@exit"` (process exit), `"port:<N>"` (local TCP port ready), `"/regex/ims"` (<=4096B), or literal substring (<=256B).
    #[serde(default)]
    pub wait_for: Option<String>,
    /// When false, disable automatic repetitive progress-line folding on large (>= 2 KiB) text stream reads.
    #[serde(default)]
    pub compact: Option<bool>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum Key {
    Enter,
    Tab,
    ShiftTab,
    Space,
    Backspace,
    Escape,
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
    PageUp,
    PageDown,
    F1,
    F2,
    F3,
    F4,
    F5,
    F6,
    F7,
    F8,
    F9,
    F10,
    F11,
    F12,
}

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ProcSendArgs {
    /// Persistent process ID (`p_<uuid>`).
    pub id: String,
    /// Literal text to write to stdin/PTY.
    #[serde(default)]
    pub text: Option<String>,
    /// Wrap `text` in bracketed paste when supported (PTY only).
    #[serde(default)]
    pub paste: bool,
    /// Named key or modifier combo (e.g. `enter`, `esc`, `tab`, `ctrl+c`, `alt+b`, `f1`..`f12`).
    #[serde(default)]
    pub key: Option<String>,
    /// Apply Ctrl modifier to `key` or single-character `text`.
    #[serde(default)]
    pub ctrl: bool,
    /// Apply Alt modifier to `key` or single-character `text`.
    #[serde(default)]
    pub alt: bool,
    /// Close stdin (EOF) after writing (piped `pty: false` processes only).
    #[serde(default)]
    pub eof: bool,
    /// Close and terminate this `p_*` process tree (mutually exclusive with input/resize/wait fields).
    #[serde(default)]
    pub close: bool,
    /// Resize PTY dimensions (`{ cols, rows }`).
    #[serde(default)]
    pub resize: Option<ResizeSpec>,
    /// Wait up to `wait_ms` after sending and return updated incremental output/screen in the same call.
    #[serde(default)]
    pub wait_ms: Option<WaitMs>,
    /// Optional view (`screen`, `stream`, `both`) when `wait_ms` is set.
    #[serde(default)]
    pub view: Option<View>,
    /// Stream output encoding when `wait_ms` is set: `text` (default UTF-8 plaintext) or `base64`.
    #[serde(default)]
    pub encoding: OutputEncoding,
    /// Optional caller-generated idempotency UUID so retried sends never write duplicate input.
    #[serde(default)]
    pub input_id: Option<Uuid>,
    /// Quiet-window coalescing delay in ms, 0..=2000; defaults to 50ms for pty:true, 0ms for pty:false; pass 0 to disable.
    #[serde(default)]
    pub settle_ms: Option<SettleMs>,
    /// Stop waiting early when matched: `"@exit"` (process exit), `"port:<N>"` (local TCP port ready), `"/regex/ims"` (<=4096B), or literal substring (<=256B).
    #[serde(default)]
    pub wait_for: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn number_json_schema_and_bounds_round_trip() {
        assert!(Limit::inline_schema());
        let schema_val = schemars::schema_for!(Limit).to_value();
        let obj = schema_val.as_object().expect("object schema");
        assert_eq!(obj.get("type").and_then(|v| v.as_str()), Some("integer"));
        assert_eq!(obj.get("minimum").and_then(|v| v.as_u64()), Some(4));
        assert_eq!(obj.get("maximum").and_then(|v| v.as_u64()), Some(12000));

        let min_ok: Limit = serde_json::from_str("4").expect("min bound");
        let max_ok: Limit = serde_json::from_str("12000").expect("max bound");
        assert_eq!(min_ok.get(), 4);
        assert_eq!(max_ok.get(), 12000);
        assert!(serde_json::from_str::<Limit>("3").is_err());
        assert!(serde_json::from_str::<Limit>("12001").is_err());
    }

    #[test]
    fn coding_agent_kind_serde_and_recognizers_roundtrip() {
        for kind in CodingAgentKind::ALL {
            let s = serde_json::to_string(&kind).expect("serialize CodingAgentKind");
            assert_eq!(s, format!("\"{}\"", kind.as_str()));
            let parsed: CodingAgentKind = serde_json::from_str(&s).expect("deserialize");
            assert_eq!(parsed, kind);
            assert_eq!(CodingAgentKind::parse(kind.as_str()), Some(kind));
        }
        assert_eq!(
            detect_coding_agent_kind("claude-code", None, None),
            CodingAgentKind::ClaudeCode
        );
        assert_eq!(
            detect_coding_agent_kind("mcp-client", None, Some("openai-codex/0.1")),
            CodingAgentKind::Codex
        );
        assert_eq!(
            detect_coding_agent_kind("agy-cli", None, None),
            CodingAgentKind::Antigravity
        );
        assert_eq!(
            detect_coding_agent_kind("custom-runner", None, Some("reqwest/0.12")),
            CodingAgentKind::Generic
        );
    }
}
