//! Host call deadline policy for clients with hard per-request RPC cutoffs (Antigravity 180s).
use std::time::Duration;

pub(crate) const DEFAULT_ANTIGRAVITY_CALL_LIMIT_MS: u64 = 180_000;
pub(crate) const HOST_DEADLINE_RESERVE_MS: u64 = 5_000;

/// Active host deadline policy for an MCP request.
///
/// When present, long-running `Explore`, `Exec`, and `Wait` calls clamp their wait budget to
/// `(limit_ms - reserve_ms) - elapsed_ms` so the server returns a graceful yield before the
/// client hard-aborts the RPC and discards all collected output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct HostDeadlinePolicy {
    pub(crate) limit_ms: u64,
    pub(crate) reserve_ms: u64,
}

impl HostDeadlinePolicy {
    pub(crate) fn parse_limit_ms(raw: Option<&str>) -> Option<Self> {
        let limit_ms = match raw {
            Some(raw) => {
                let trimmed = raw.trim();
                if trimmed.is_empty() {
                    DEFAULT_ANTIGRAVITY_CALL_LIMIT_MS
                } else {
                    match trimmed.parse::<u64>() {
                        Ok(0) => return None,
                        Ok(v) if v <= HOST_DEADLINE_RESERVE_MS => return None,
                        Ok(v) => v,
                        Err(_) => DEFAULT_ANTIGRAVITY_CALL_LIMIT_MS,
                    }
                }
            }
            None => DEFAULT_ANTIGRAVITY_CALL_LIMIT_MS,
        };
        Some(Self {
            limit_ms,
            reserve_ms: HOST_DEADLINE_RESERVE_MS,
        })
    }

    pub(crate) fn from_env() -> Option<Self> {
        let raw = std::env::var("REACH_ANTIGRAVITY_CALL_LIMIT_MS").ok();
        Self::parse_limit_ms(raw.as_deref())
    }

    /// Universal opt-in host call deadline (`REACH_HOST_CALL_LIMIT_MS`) for non-Antigravity
    /// MCP gateways with short RPC timeouts (e.g. 25s–30s proxy deadlines).
    pub(crate) fn from_generic_env() -> Option<Self> {
        let raw = std::env::var("REACH_HOST_CALL_LIMIT_MS").ok()?;
        let trimmed = raw.trim();
        if trimmed.is_empty() {
            return None;
        }
        let v = trimmed.parse::<u64>().ok()?;
        if v <= HOST_DEADLINE_RESERVE_MS {
            return None;
        }
        Some(Self {
            limit_ms: v,
            reserve_ms: HOST_DEADLINE_RESERVE_MS,
        })
    }

    pub(crate) fn effective_max_wait_ms(self, elapsed: Duration) -> u64 {
        let ceiling = self.limit_ms.saturating_sub(self.reserve_ms);
        ceiling.saturating_sub(elapsed.as_millis() as u64)
    }

    fn limit_label(self) -> String {
        if self.limit_ms.is_multiple_of(1_000) && self.limit_ms >= 1_000 {
            format!("{}s", self.limit_ms / 1_000)
        } else {
            format!("{}ms", self.limit_ms)
        }
    }

    fn wait_hint_ms(self) -> u64 {
        self.limit_ms
            .saturating_sub(self.reserve_ms)
            .saturating_sub(5_000)
            .max(1_000)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn format_not_finished_notice(self, cell_id: &str) -> String {
        self.format_not_finished_notice_for_dialect(
            cell_id,
            crate::operation::DialectKind::Canonical,
        )
    }

    pub(crate) fn format_not_finished_notice_for_dialect(
        self,
        cell_id: &str,
        dialect: crate::operation::DialectKind,
    ) -> String {
        use crate::operation::OuterToolKind;
        let limit_label = self.limit_label();
        let wait_hint = self.wait_hint_ms();
        let overlay = dialect.overlay();
        let wait_id = overlay.outer_param(OuterToolKind::Wait, "id");
        let wait_ms = overlay.outer_param(OuterToolKind::Wait, "wait_ms");
        let cancel_id = overlay.outer_param(OuterToolKind::Cancel, "id");
        format!(
            "NOT FINISHED (paused before host {limit_label} call deadline): cell {cell_id} is still running. Do not re-run it; call Wait({{ {wait_id}: \"{cell_id}\", {wait_ms}: {wait_hint} }}) or Cancel({{ {cancel_id}: \"{cell_id}\" }})."
        )
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn format_proc_not_finished_notice(self, proc_id: &str) -> String {
        self.format_proc_not_finished_notice_for_dialect(
            proc_id,
            crate::operation::DialectKind::Canonical,
        )
    }

    pub(crate) fn format_proc_not_finished_notice_for_dialect(
        self,
        proc_id: &str,
        dialect: crate::operation::DialectKind,
    ) -> String {
        use crate::operation::OuterToolKind;
        let limit_label = self.limit_label();
        let wait_hint = self.wait_hint_ms();
        let overlay = dialect.overlay();
        let wait_id = overlay.outer_param(OuterToolKind::Wait, "id");
        let wait_ms = overlay.outer_param(OuterToolKind::Wait, "wait_ms");
        let cancel_id = overlay.outer_param(OuterToolKind::Cancel, "id");
        format!(
            "NOT FINISHED (paused before host {limit_label} call deadline): process {proc_id} is still running. Do not re-run it; call Wait({{ {wait_id}: \"{proc_id}\", {wait_ms}: {wait_hint} }}) or Cancel({{ {cancel_id}: \"{proc_id}\" }})."
        )
    }
}

/// Test-only Axum request extension allowing parallel HTTP integration tests to inject
/// short host deadlines without mutating process-global environment variables.
#[cfg(test)]
#[derive(Clone, Copy, Debug)]
pub(crate) struct HostDeadlineOverride(pub(crate) Option<HostDeadlinePolicy>);

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_limit_ms_handles_default_disabled_enabled_and_invalid() {
        let default = Some(HostDeadlinePolicy {
            limit_ms: DEFAULT_ANTIGRAVITY_CALL_LIMIT_MS,
            reserve_ms: HOST_DEADLINE_RESERVE_MS,
        });
        assert_eq!(HostDeadlinePolicy::parse_limit_ms(None), default);
        assert_eq!(HostDeadlinePolicy::parse_limit_ms(Some("")), default);
        assert_eq!(HostDeadlinePolicy::parse_limit_ms(Some("0")), None);
        assert_eq!(HostDeadlinePolicy::parse_limit_ms(Some("5000")), None);
        assert_eq!(
            HostDeadlinePolicy::parse_limit_ms(Some("5001")),
            Some(HostDeadlinePolicy {
                limit_ms: 5_001,
                reserve_ms: HOST_DEADLINE_RESERVE_MS,
            })
        );
        assert_eq!(HostDeadlinePolicy::parse_limit_ms(Some("invalid")), default);
    }

    #[test]
    fn effective_max_wait_clamps_and_saturates() {
        let p = HostDeadlinePolicy {
            limit_ms: 180_000,
            reserve_ms: 5_000,
        };
        assert_eq!(p.effective_max_wait_ms(Duration::ZERO), 175_000);
        assert_eq!(p.effective_max_wait_ms(Duration::from_secs(10)), 165_000);
        assert_eq!(p.effective_max_wait_ms(Duration::from_secs(200)), 0);
    }

    #[test]
    fn default_notice_contains_required_guidance() {
        let p = HostDeadlinePolicy {
            limit_ms: DEFAULT_ANTIGRAVITY_CALL_LIMIT_MS,
            reserve_ms: HOST_DEADLINE_RESERVE_MS,
        };
        let msg = p.format_not_finished_notice("c_abc123");
        assert!(msg.contains("NOT FINISHED"), "{msg}");
        assert!(msg.contains("180s"), "{msg}");
        assert!(msg.contains("c_abc123"), "{msg}");
        assert!(
            msg.contains("Wait({ id: \"c_abc123\", wait_ms: 170000 })"),
            "{msg}"
        );
        assert!(msg.contains("Cancel({ id: \"c_abc123\" })"), "{msg}");
        let proc_msg = p.format_proc_not_finished_notice("p_def456");
        assert!(proc_msg.contains("NOT FINISHED"), "{proc_msg}");
        assert!(proc_msg.contains("process p_def456"), "{proc_msg}");
        assert!(
            proc_msg.contains("Wait({ id: \"p_def456\", wait_ms: 170000 })"),
            "{proc_msg}"
        );
        assert!(
            proc_msg.contains("Cancel({ id: \"p_def456\" })"),
            "{proc_msg}"
        );
    }
}
