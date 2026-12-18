pub mod admin;
pub mod audit;
pub mod auth;
pub mod catalog;
pub mod changes;
pub mod code_mode;
pub mod config;
pub mod context;
pub mod engine;
pub mod error;
pub mod files;
pub mod format;
pub mod http;
pub mod image;
pub mod jobs;
pub mod journal;
pub mod normalize;
pub mod operation;
pub mod outline;
pub mod patch;
pub mod policy;
pub mod process;
pub mod results;
pub mod terminal;
pub mod terminal_output;
pub(crate) mod util;
#[cfg(windows)]
mod windows_pty;
pub use config::{Config, Durability, JsEngine, PromptMode, ServerMode, ShellKind, SshConfig};
#[cfg(windows)]
pub use windows_pty::{DetachedProcess, spawn_detached_with_stdio};
#[cfg(test)]
mod admin_tests;
#[cfg(test)]
mod behavioral_tests;
#[cfg(test)]
mod http_tests;
#[cfg(test)]
mod integration_tests;
#[cfg(test)]
mod terminal_tests;
