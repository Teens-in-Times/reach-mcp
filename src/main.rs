mod cli;

use anyhow::{Context, Result};

fn main() -> Result<()> {
    // Intercept the hidden V8 worker BEFORE initializing Tokio or parsing config/CLI
    // flags so worker processes never read credentials, touch state, or open sockets.
    #[cfg(feature = "js-v8")]
    if std::env::args_os()
        .nth(1)
        .is_some_and(|a| a == reach_mcp::code_mode::WORKER_ARG)
    {
        return reach_mcp::code_mode::run_worker();
    }
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()
        .context("Failed to start Tokio runtime")?
        .block_on(cli::run())
}
