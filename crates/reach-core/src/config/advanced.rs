//! Optional power-user tuning tier (`config.json` -> `advanced`).
use crate::{
    operation::dialect::DialectSetting,
    types::{DEFAULT_MAX_OUTPUT_TOKENS, Durability, ExecLimits, PromptStyle, TelemetryMode},
};
use serde::{Deserialize, Serialize};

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
