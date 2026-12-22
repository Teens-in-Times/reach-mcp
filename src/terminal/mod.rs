//! Persistent processes (`proc_open`, `proc_read`, `proc_send`) — both piped daemons (`pty: false`)
//! and interactive PTYs (`pty: true`), independent of cells and MCP transport sessions.
mod protocol;
mod queue;
mod record;
mod session;

pub use crate::types::{Backend, Key, ProcOpenArgs, ProcReadArgs, ProcSendArgs, View};
pub use record::{Delivery, ReadReceipt, Record, SendReceipt, State};
pub use session::{Limits, Terminals};

pub fn backend() -> Backend {
    #[cfg(windows)]
    {
        crate::windows_pty::capabilities()
    }
    #[cfg(not(windows))]
    {
        Backend {
            implementation: "unix_pty_unverified".into(),
            available: true,
            alternate_screen: true,
            process_tree_owned_before_start: false,
            error: None,
        }
    }
}

#[cfg(test)]
mod tests;
