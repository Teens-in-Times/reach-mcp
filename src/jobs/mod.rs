//! Durable task lifecycle, persistence, ownership, and ephemeral ledger reclamation.
mod output;
mod record;
mod registry;
mod store;
mod streams;
#[cfg(test)]
mod tests;

pub(crate) use crate::util::trim_incomplete_utf8_tail;
#[cfg(test)]
pub use output::OutputEncoding;
pub use output::{clean_terminal_noise, decode_text_bytes};
#[cfg(test)]
pub use record::State;
pub use record::{
    Completion, LivePreview, Phase, Report, StreamStats, TaskOutput, now, wire_status,
};
pub(crate) use registry::ActiveTaskGuard;
#[cfg(test)]
pub use registry::Limits;
pub use registry::{Jobs, Task};
#[cfg(windows)]
pub(crate) use streams::Stdin;
pub(crate) use streams::write_stdin_with_deadline;
