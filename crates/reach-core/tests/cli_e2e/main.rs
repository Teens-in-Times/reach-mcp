//! External CLI lifecycle and two-phase transactional self-upgrade E2E suite (zero V8 linkage).

mod upgrade_e2e;
#[cfg(windows)]
mod windows_background_stdio;
