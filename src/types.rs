//! Shared L0 leaf data types, enums, wire argument structs, and constants.
use crate::util::{hash, is_zero};
use schemars::{JsonSchema, Schema, SchemaGenerator};
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::json;
use std::{borrow::Cow, collections::BTreeMap, path::PathBuf};
use uuid::Uuid;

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
        json!({"type":"integer","minimum":MIN,"maximum":MAX})
            .try_into()
            .expect("static integer json schema")
    }
}
pub type Wait = Number<0, 300>;
pub type Limit = Number<4, 12000>;

pub const DEFAULT_MAX_OUTPUT_TOKENS: usize = 10_000;
pub const MIN_MAX_OUTPUT_TOKENS: usize = 128;
pub const MAX_MAX_OUTPUT_TOKENS: usize = 50_000;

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

/// Exposed outer MCP tool surface (`split` 5-tool approval surface vs `unified` 4-tool YOLO surface).
#[derive(
    Clone, Copy, Debug, Default, PartialEq, Eq, Hash, Serialize, Deserialize, schemars::JsonSchema,
)]
#[serde(rename_all = "snake_case")]
pub enum ToolSurface {
    /// 5-tool approval surface: Explore (read-only) + Exec + Wait + Tasks + Cancel.
    #[default]
    Split,
    /// 4-tool unified surface (recommended for YOLO/auto-approve agents): Exec + Wait + Tasks + Cancel.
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
    /// Full filesystem access (within OS account permissions), still blocking Reach internal
    /// private files (`auth_file`, `state_dir`, `tickets_file`, `.lock`, binary/ConPTY) and
    /// server `config.protected_paths`.
    #[default]
    All,
    /// Allowlist: only paths inside `roots` are permitted.
    Allow,
    /// Denylist: full filesystem access EXCEPT `denied_paths` (plus Reach protected files).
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

#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct OpenArgs {
    pub cwd: Option<PathBuf>,
    pub program: Option<String>,
    #[serde(default)]
    pub args: Vec<String>,
    #[serde(default)]
    pub env: BTreeMap<String, String>,
    pub rows: Option<Number<2, 120>>,
    pub cols: Option<Number<10, 240>>,
    /// Optional caller-generated retry ID. Reusing it never spawns a second terminal.
    pub operation_id: Option<Uuid>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(rename_all = "snake_case")]
pub enum View {
    Screen,
    Stream,
    Both,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ReadArgs {
    pub terminal_id: Uuid,
    pub cursor: Option<u64>,
    pub view: Option<View>,
    pub since_screen: Option<String>,
    /// Require a specific screen version while paging; a changed screen returns conflict.
    pub expected_screen: Option<String>,
    pub start_row: Option<Number<0, 119>>,
    pub rows: Option<Number<1, 120>>,
    /// Include up to N lines of scrollback history above the active viewport (main screen only).
    pub scrollback: Option<Number<1, 500>>,
    pub limit: Option<Limit>,
    pub wait_seconds: Option<Wait>,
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
pub struct InputArgs {
    pub terminal_id: Uuid,
    /// Literal text to write to the PTY. Can be combined with `key`; when both are provided, `text` is written first followed by `key` in a single write.
    #[serde(default)]
    pub text: Option<String>,
    /// Wrap `text` in bracketed paste when supported (only valid with `text`).
    #[serde(default)]
    pub paste: bool,
    /// Named key or modifier combo (e.g. `enter`, `esc`, `tab`, `shift+tab`, `up`, `ctrl+c`, `alt+b`, `f1`..`f12`). Can be combined with `text`; when both are provided, `text` is written first followed by `key` in a single write.
    #[serde(default)]
    pub key: Option<String>,
    pub input_id: Option<Uuid>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct ResizeArgs {
    pub terminal_id: Uuid,
    pub rows: Number<2, 120>,
    pub cols: Number<10, 240>,
}
#[derive(Debug, Clone, Serialize, Deserialize, JsonSchema)]
#[serde(deny_unknown_fields)]
pub struct Id {
    pub terminal_id: Uuid,
}
