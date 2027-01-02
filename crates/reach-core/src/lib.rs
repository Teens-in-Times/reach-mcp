pub mod admin;
pub mod audit;
pub mod auth;
pub mod catalog;
pub(crate) mod changes;
pub mod code_mode;
pub mod config;
pub(crate) mod context;
pub mod engine;
pub mod error;
pub(crate) mod files;
pub(crate) mod format;
pub mod http;
pub(crate) mod image;
pub(crate) mod jobs;
pub(crate) mod journal;
pub(crate) mod media;
pub(crate) mod normalize;
pub mod operation;
pub mod ops;
pub(crate) mod outline;
pub mod policy;
pub mod process;
pub(crate) mod results;
pub(crate) mod sleep;
pub mod terminal;
pub(crate) mod terminal_output;
pub(crate) mod transfer;
pub mod types;
pub(crate) mod util;
#[cfg(windows)]
mod windows_pty;
pub use config::{
    AdvancedConfig, Config, Durability, PromptMode, ReachHome, ShellKind, TelemetryMode,
    ToolSurface,
};
pub use operation::dialect::{DialectKind, DialectSetting};
pub use types::PromptStyle;
#[cfg(windows)]
pub use windows_pty::{DetachedProcess, spawn_detached_with_stdio};
#[cfg(test)]
mod admin_tests;
#[cfg(test)]
mod behavioral_tests;
#[cfg(test)]
mod chaos_tests;
#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod terminal_tests;
#[cfg(test)]
pub(crate) mod tests;
