//! Durable task lifecycle, persistence, ownership, and ephemeral ledger reclamation.
mod output;
mod record;
mod registry;
mod store;
mod streams;
#[cfg(test)]
mod tests;

pub(crate) use crate::util::trim_incomplete_utf8_tail;
pub use output::{Data, Page, PollReport, clean_terminal_noise, decode_text_bytes};
#[cfg(test)]
pub use output::{OutputEncoding, OutputPages};
#[cfg(test)]
pub use record::Summary;
pub use record::{
    CommandOutput, Completion, List, LivePreview, Phase, Report, State, StreamStats, TaskOutput,
    now, wire_status,
};
pub(crate) use registry::ActiveTaskGuard;
#[cfg(test)]
pub use registry::Limits;
pub use registry::{Jobs, Task};
pub use streams::Stdin;
pub(crate) use streams::write_stdin_with_deadline;
