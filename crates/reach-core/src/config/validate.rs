//! Validation helpers for v4 `Config` and `AdvancedConfig`.
use super::{
    Config,
    advanced::{MAX_REQUESTS_PER_MINUTE, MIN_REQUESTS_PER_MINUTE, MIN_TERMINAL_IDLE_S},
};
use anyhow::{Result, ensure};

pub(super) fn is_valid_allowed_host(entry: &str) -> bool {
    if entry.is_empty() || entry.len() > 253 {
        return false;
    }
    if entry.contains(':') {
        return entry.parse::<std::net::Ipv6Addr>().is_ok();
    }
    if entry.parse::<std::net::Ipv4Addr>().is_ok() {
        return true;
    }
    // Strict DNS hostname validation: dot-separated ASCII alphanumeric/hyphen labels,
    // no empty labels (blocks leading/trailing dots) and no leading/trailing hyphens.
    entry.split('.').all(|label| {
        !label.is_empty()
            && label.len() <= 63
            && !label.starts_with('-')
            && !label.ends_with('-')
            && label
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b == b'-')
    })
}

/// Validate all JSON schema fields and bounds without touching `credentials.json`.
pub(super) fn validate_schema(cfg: &Config) -> Result<()> {
    ensure!(cfg.listen.port() > 0, "Listener port must be positive");
    ensure!(
        cfg.listen.ip().is_loopback(),
        "Listener must be loopback; use reach-connect or a separately authenticated TLS gateway"
    );
    if let Some(admin_listen) = cfg.admin_listen {
        ensure!(
            admin_listen.port() > 0,
            "Admin listener port must be positive"
        );
        ensure!(
            admin_listen.ip().is_loopback() && admin_listen != cfg.listen,
            "Admin must use a separate loopback listener"
        );
    }
    ensure!(
        cfg.default_cwd.is_absolute() && cfg.default_cwd.is_dir(),
        "default_cwd must be an existing absolute directory"
    );
    for p in &cfg.protected_paths {
        ensure!(
            p.is_absolute(),
            "protected_paths entry must be absolute: {}",
            p.display()
        );
    }
    if let Some(label) = &cfg.host_label {
        let trimmed = label.trim();
        ensure!(
            !trimmed.is_empty()
                && trimmed.chars().count() <= 64
                && trimmed.chars().all(|c| !c.is_control() && c != '`'),
            "host_label must be 1..=64 printable characters without backticks or control characters"
        );
    }
    for host in &cfg.allowed_hosts {
        ensure!(
            is_valid_allowed_host(host),
            "allowed_hosts entry must be a bare hostname or IP without whitespace, control chars, wildcards, '/', '@', or port: '{host}'"
        );
    }
    ensure!(
        (MIN_REQUESTS_PER_MINUTE..=MAX_REQUESTS_PER_MINUTE)
            .contains(&cfg.advanced.requests_per_minute),
        "advanced.requests_per_minute must be in {MIN_REQUESTS_PER_MINUTE}..={MAX_REQUESTS_PER_MINUTE}, got {}",
        cfg.advanced.requests_per_minute
    );
    let min_tok = crate::types::MIN_MAX_OUTPUT_TOKENS;
    let max_tok = crate::types::MAX_MAX_OUTPUT_TOKENS;
    ensure!(
        (min_tok..=max_tok).contains(&cfg.advanced.default_max_output_tokens),
        "advanced.default_max_output_tokens must be in {min_tok}..={max_tok}, got {}",
        cfg.advanced.default_max_output_tokens
    );
    ensure!(
        cfg.advanced.terminal_idle_s >= MIN_TERMINAL_IDLE_S,
        "advanced.terminal_idle_s must be >= {MIN_TERMINAL_IDLE_S}, got {}",
        cfg.advanced.terminal_idle_s
    );
    Ok(())
}

/// Full runtime validation: schema bounds + derived home paths + credential store readability.
pub(super) fn validate_full(cfg: &Config) -> Result<()> {
    validate_schema(cfg)?;
    ensure!(
        cfg.auth_file.is_absolute() && cfg.state_dir.is_absolute(),
        "derived auth_file and state_dir must be absolute (bind a ReachHome before validating)"
    );
    crate::auth::Store::load(&cfg.auth_file)?;
    Ok(())
}
