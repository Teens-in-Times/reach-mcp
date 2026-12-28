//! Admin API handlers for detached Reach Core restart, transactional self-upgrade,
//! rollback, and upgrade status inspection.
//!
//! Detached upgrades and rollbacks run in two phases so the running daemon stays online during
//! download/verification and the cutover process is spawned directly by the host `reach` daemon
//! (outside any MCP tool Job Object or process group):
//! 1. Online Phase 1 (`reach upgrade --stage-only --require-sha256`): downloads/copies archive,
//!    verifies SHA-256, runs preflight `--version` probe, and copies a temp runner binary into
//!    `<REACH_HOME>/state/upgrade-staging/`.
//! 2. Detached Phase 2: after returning `202 Accepted` and a short grace delay, spawns the copied
//!    runner detached to stop Core (`--core-only` by default), swap binaries, verify `/health`,
//!    and persist the terminal outcome in `<REACH_HOME>/state/upgrade-status.json`.

pub(crate) use super::service_cmds::ValidatedUpgradeRequest;
pub(super) use super::service_cmds::current_install_dir;
use super::{
    Admin, ApiError, ApiResult, audit, fail,
    service_cmds::{
        StagePhaseError, build_detached_rollback_command, build_detached_upgrade_command,
        run_stage_upgrade_phase1, spawn_detached_restart, stage_rollback_runner,
    },
};
use crate::{
    config::ReachHome,
    ops::upgrade_status::{
        DEFAULT_UPGRADE_REPO, UpgradeOperation, UpgradePhase, UpgradeStatusRecord,
        is_regular_non_symlink, is_upgrade_active, read_rollback_slot_summary, read_upgrade_status,
        sanitize_error_summary, validate_github_repo, validate_release_tag, validate_sha256_hex,
        write_upgrade_status,
    },
};
use anyhow::{Context, Result};
use axum::{Json, extract::State, http::StatusCode};
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    fs,
    path::PathBuf,
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) type RestartHook = Arc<dyn Fn() + Send + Sync>;
pub(super) type UpgradeHook = Arc<dyn Fn(ValidatedUpgradeRequest) -> Result<String> + Send + Sync>;
pub(super) type RollbackHook = Arc<dyn Fn(bool, bool) + Send + Sync>;

const SERVICE_GRACE_DELAY_MS: u64 = 250;
const RESTART_LEASE_MS: u64 = 30_000;
const UPGRADE_LEASE_MS: u64 = 120_000;

fn default_core_only_true() -> bool {
    true
}

/// Monotonic millisecond clock for service operation leases. Wall-clock time is not used so
/// NTP/manual clock adjustments cannot freeze or prematurely expire an active lease.
fn now_lease_ms() -> u64 {
    static START: std::sync::OnceLock<Instant> = std::sync::OnceLock::new();
    let start = START.get_or_init(Instant::now);
    (start.elapsed().as_millis().min(u64::MAX as u128) as u64).saturating_add(1)
}

/// Coordinated concurrency gate shared across restart, upgrade, and rollback endpoints.
#[derive(Default)]
pub(super) struct ServiceOpGate {
    in_flight: AtomicBool,
    detached_until_ms: AtomicU64,
}

impl ServiceOpGate {
    fn try_begin(self: &Arc<Self>, now_ms: u64) -> Option<ServiceOpGuard> {
        if self.detached_until_ms.load(Ordering::SeqCst) > now_ms {
            return None;
        }
        if self
            .in_flight
            .compare_exchange(false, true, Ordering::SeqCst, Ordering::SeqCst)
            .is_err()
        {
            return None;
        }
        // Re-check detached lease after acquiring in_flight to eliminate handoff races.
        if self.detached_until_ms.load(Ordering::SeqCst) > now_ms {
            self.in_flight.store(false, Ordering::SeqCst);
            return None;
        }
        Some(ServiceOpGuard {
            gate: Arc::clone(self),
            released: false,
        })
    }

    fn release_detached_lease(&self, lease_until_ms: u64) {
        let _ = self.detached_until_ms.compare_exchange(
            lease_until_ms,
            0,
            Ordering::SeqCst,
            Ordering::SeqCst,
        );
    }

    fn is_busy(&self, now_ms: u64) -> bool {
        self.in_flight.load(Ordering::SeqCst)
            || self.detached_until_ms.load(Ordering::SeqCst) > now_ms
    }

    pub(super) fn is_busy_now(&self) -> bool {
        self.is_busy(now_lease_ms())
    }
}

struct ServiceOpGuard {
    gate: Arc<ServiceOpGate>,
    released: bool,
}

impl ServiceOpGuard {
    /// Atomically transition from in-process `in_flight` to a detached lease with zero gap.
    fn arm_detached_lease(mut self, now_ms: u64, lease_ms: u64) -> u64 {
        let until = now_ms.saturating_add(lease_ms);
        self.gate.detached_until_ms.store(until, Ordering::SeqCst);
        self.gate.in_flight.store(false, Ordering::SeqCst);
        self.released = true;
        until
    }
}

impl Drop for ServiceOpGuard {
    fn drop(&mut self) {
        if !self.released {
            self.gate.in_flight.store(false, Ordering::SeqCst);
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct UpgradeRequest {
    #[serde(default)]
    version: Option<String>,
    #[serde(default)]
    repo: Option<String>,
    #[serde(default)]
    file: Option<String>,
    #[serde(default)]
    sha256: Option<String>,
    #[serde(default = "default_core_only_true")]
    core_only: bool,
    #[serde(default)]
    no_restart: bool,
}

impl Default for UpgradeRequest {
    fn default() -> Self {
        Self {
            version: None,
            repo: None,
            file: None,
            sha256: None,
            core_only: true,
            no_restart: false,
        }
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct RollbackRequest {
    #[serde(default = "default_core_only_true")]
    core_only: bool,
    #[serde(default)]
    no_restart: bool,
}

impl Default for RollbackRequest {
    fn default() -> Self {
        Self {
            core_only: true,
            no_restart: false,
        }
    }
}

fn trim_non_empty(raw: Option<String>) -> Option<String> {
    raw.map(|s| s.trim().to_owned()).filter(|s| !s.is_empty())
}

fn validate_upgrade_request(
    req: UpgradeRequest,
) -> std::result::Result<ValidatedUpgradeRequest, ApiError> {
    let version = trim_non_empty(req.version);
    if let Some(ref v) = version {
        validate_release_tag(v)
            .map_err(|e| fail(StatusCode::BAD_REQUEST, &sanitize_error_summary(&e)))?;
    }

    let repo = trim_non_empty(req.repo).unwrap_or_else(|| DEFAULT_UPGRADE_REPO.to_owned());
    validate_github_repo(&repo)
        .map_err(|e| fail(StatusCode::BAD_REQUEST, &sanitize_error_summary(&e)))?;

    let sha256 = match trim_non_empty(req.sha256) {
        Some(raw) => Some(
            validate_sha256_hex(&raw)
                .map_err(|e| fail(StatusCode::BAD_REQUEST, &sanitize_error_summary(&e)))?,
        ),
        None => None,
    };

    let file = match trim_non_empty(req.file) {
        Some(raw) => {
            if raw.contains('\0') {
                return Err(fail(StatusCode::BAD_REQUEST, "Invalid archive file path"));
            }
            let path = PathBuf::from(&raw);
            if !path.is_absolute() {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Offline upgrade `file` must be an absolute path",
                ));
            }
            if !is_regular_non_symlink(&path) {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Offline upgrade `file` must point to an existing regular non-symlink file",
                ));
            }
            let has_adjacent_sums = path
                .parent()
                .is_some_and(|p| is_regular_non_symlink(&p.join("SHA256SUMS.txt")));
            if sha256.is_none() && !has_adjacent_sums {
                return Err(fail(
                    StatusCode::BAD_REQUEST,
                    "Offline API upgrade requires `sha256` or an adjacent SHA256SUMS.txt",
                ));
            }
            Some(path)
        }
        None => None,
    };

    Ok(ValidatedUpgradeRequest {
        version,
        repo,
        file,
        sha256,
        core_only: req.core_only,
        no_restart: req.no_restart,
    })
}

pub(super) async fn restart_service(
    State(admin): State<Admin>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let now_ms = now_lease_ms();
    let Some(guard) = admin.service_ops.try_begin(now_ms) else {
        return Err(fail(
            StatusCode::CONFLICT,
            "A service restart, upgrade, or rollback is already in progress",
        ));
    };

    let home = ReachHome::new(admin.hand.config.home_dir.clone());
    let home_check = home.clone();
    let lock_active = tokio::task::spawn_blocking(move || is_upgrade_active(&home_check))
        .await
        .unwrap_or(false);
    if lock_active {
        return Err(fail(
            StatusCode::CONFLICT,
            "An upgrade or rollback is currently active on disk",
        ));
    }

    audit(&admin, "service.restart", "core").await;
    let lease_until = guard.arm_detached_lease(now_lease_ms(), RESTART_LEASE_MS);
    let hook = admin.restart_hook.clone();
    let home_dir = admin.hand.config.home_dir.clone();
    let config_file = admin.hand.config.config_file.clone();
    let gate = admin.service_ops.clone();

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(SERVICE_GRACE_DELAY_MS)).await;
        if let Some(cb) = hook {
            cb();
            gate.release_detached_lease(lease_until);
        } else {
            let spawned =
                tokio::task::spawn_blocking(move || spawn_detached_restart(home_dir, config_file))
                    .await
                    .unwrap_or(false);
            if !spawned {
                gate.release_detached_lease(lease_until);
            }
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "restarting": true,
        })),
    ))
}

pub(super) async fn upgrade_service(
    State(admin): State<Admin>,
    Json(req): Json<UpgradeRequest>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let validated = validate_upgrade_request(req)?;
    let now_ms = now_lease_ms();
    let Some(guard) = admin.service_ops.try_begin(now_ms) else {
        return Err(fail(
            StatusCode::CONFLICT,
            "A service restart, upgrade, or rollback is already in progress",
        ));
    };

    let home_dir = admin.hand.config.home_dir.clone();
    let config_file = admin.hand.config.config_file.clone();
    let home = ReachHome::new(home_dir.clone());

    let home_check = home.clone();
    let lock_active = tokio::task::spawn_blocking(move || is_upgrade_active(&home_check))
        .await
        .unwrap_or(false);
    if lock_active {
        return Err(fail(
            StatusCode::CONFLICT,
            "Another Reach upgrade or rollback is already in progress",
        ));
    }

    // Injectable deterministic test hook (skips subprocess staging & detached process spawn).
    if let Some(hook) = admin.upgrade_hook.clone() {
        let target_ver = hook(validated.clone())
            .map_err(|e| fail(StatusCode::BAD_REQUEST, &sanitize_error_summary(&e)))?;
        let source = if validated.file.is_some() {
            "local-file".to_owned()
        } else {
            format!("github:{}@{target_ver}", validated.repo)
        };
        let status_rec = UpgradeStatusRecord::new(
            UpgradeOperation::Upgrade,
            UpgradePhase::Swapping,
            env!("CARGO_PKG_VERSION"),
            Some(target_ver.clone()),
            validated.core_only,
            Some(source),
        );
        let home_for_write = home.clone();
        let rec_for_write = status_rec.clone();
        let _ = tokio::task::spawn_blocking(move || {
            write_upgrade_status(&home_for_write, &rec_for_write)
        })
        .await;
        audit(
            &admin,
            "service.upgrade",
            if validated.core_only { "core" } else { "full" },
        )
        .await;
        let lease_until = guard.arm_detached_lease(now_lease_ms(), UPGRADE_LEASE_MS);
        let gate = admin.service_ops.clone();
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(SERVICE_GRACE_DELAY_MS)).await;
            gate.release_detached_lease(lease_until);
        });
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "ok": true,
                "upgrading": true,
                "core_only": validated.core_only,
                "from_version": env!("CARGO_PKG_VERSION"),
                "to_version": target_ver,
                "status": status_rec,
            })),
        ));
    }

    // Phase 1 (online, zero downtime): download/verify/preflight/stage via hidden CLI mode.
    let stage_home = home_dir.clone();
    let stage_cfg = config_file.clone();
    let stage_req = validated.clone();
    let manifest = tokio::task::spawn_blocking(move || {
        run_stage_upgrade_phase1(&stage_home, &stage_cfg, &stage_req)
    })
    .await
    .map_err(|e| {
        fail(
            StatusCode::INTERNAL_SERVER_ERROR,
            &format!("Staging task failed: {e}"),
        )
    })?
    .map_err(StagePhaseError::into_api_error)?;

    let status_rec = UpgradeStatusRecord::new(
        UpgradeOperation::Upgrade,
        UpgradePhase::Swapping,
        manifest.from_version.clone(),
        Some(manifest.target_version.clone()),
        manifest.core_only,
        Some(manifest.source.clone()),
    );
    let home_for_status = home.clone();
    let rec_for_status = status_rec.clone();
    let _ = tokio::task::spawn_blocking(move || {
        write_upgrade_status(&home_for_status, &rec_for_status)
    })
    .await;

    audit(
        &admin,
        "service.upgrade",
        if manifest.core_only { "core" } else { "full" },
    )
    .await;

    let lease_until = guard.arm_detached_lease(now_lease_ms(), UPGRADE_LEASE_MS);
    let gate = admin.service_ops.clone();
    let no_restart = validated.no_restart;
    let manifest_for_spawn = manifest.clone();
    let mut rec_for_err = status_rec.clone();

    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(SERVICE_GRACE_DELAY_MS)).await;
        let spawn_res = tokio::task::spawn_blocking(move || -> Result<()> {
            let mut cmd = build_detached_upgrade_command(
                &manifest_for_spawn,
                &home_dir,
                &config_file,
                no_restart,
            );
            cmd.spawn()
                .context("Failed to spawn detached upgrade worker")?;
            Ok(())
        })
        .await;
        let err_msg = match spawn_res {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(sanitize_error_summary(&e)),
            Err(e) => Some(format!("Detached upgrade task join error: {e}")),
        };
        if let Some(msg) = err_msg {
            eprintln!("Admin detached upgrade spawn failed: {msg}");
            let _ = fs::remove_file(&manifest.staged_archive);
            let _ = fs::remove_file(&manifest.runner_exe);
            rec_for_err.transition(UpgradePhase::Failed, Some(msg), None);
            let _ = tokio::task::spawn_blocking(move || write_upgrade_status(&home, &rec_for_err))
                .await;
            gate.release_detached_lease(lease_until);
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "upgrading": true,
            "core_only": status_rec.core_only,
            "from_version": status_rec.from_version,
            "to_version": status_rec.to_version,
            "status": status_rec,
        })),
    ))
}

pub(super) async fn rollback_service(
    State(admin): State<Admin>,
    Json(req): Json<RollbackRequest>,
) -> std::result::Result<(StatusCode, Json<Value>), ApiError> {
    let now_ms = now_lease_ms();
    let Some(guard) = admin.service_ops.try_begin(now_ms) else {
        return Err(fail(
            StatusCode::CONFLICT,
            "A service restart, upgrade, or rollback is already in progress",
        ));
    };

    let home_dir = admin.hand.config.home_dir.clone();
    let config_file = admin.hand.config.config_file.clone();
    let home = ReachHome::new(home_dir.clone());

    let home_check = home.clone();
    let (lock_active, slot) = tokio::task::spawn_blocking(move || {
        let active = is_upgrade_active(&home_check);
        let slot = current_install_dir()
            .as_deref()
            .and_then(read_rollback_slot_summary);
        (active, slot)
    })
    .await
    .unwrap_or((false, None));

    if lock_active {
        return Err(fail(
            StatusCode::CONFLICT,
            "Another Reach upgrade or rollback is already in progress",
        ));
    }

    if let Some(hook) = admin.rollback_hook.clone() {
        let effective_core_only = req.core_only || slot.as_ref().is_some_and(|s| s.core_only);
        let to_ver = slot
            .as_ref()
            .map(|s| s.from_version.clone())
            .unwrap_or_else(|| "previous".to_owned());
        let status_rec = UpgradeStatusRecord::new(
            UpgradeOperation::Rollback,
            UpgradePhase::Swapping,
            env!("CARGO_PKG_VERSION"),
            Some(to_ver.clone()),
            effective_core_only,
            Some("rollback-slot".to_owned()),
        );
        let home_for_write = home.clone();
        let rec_for_write = status_rec.clone();
        let _ = tokio::task::spawn_blocking(move || {
            write_upgrade_status(&home_for_write, &rec_for_write)
        })
        .await;
        audit(
            &admin,
            "service.rollback",
            if effective_core_only { "core" } else { "full" },
        )
        .await;
        let lease_until = guard.arm_detached_lease(now_lease_ms(), UPGRADE_LEASE_MS);
        let gate = admin.service_ops.clone();
        let no_restart = req.no_restart;
        tokio::spawn(async move {
            tokio::time::sleep(Duration::from_millis(SERVICE_GRACE_DELAY_MS)).await;
            hook(effective_core_only, no_restart);
            gate.release_detached_lease(lease_until);
        });
        return Ok((
            StatusCode::ACCEPTED,
            Json(json!({
                "ok": true,
                "rolling_back": true,
                "core_only": effective_core_only,
                "from_version": env!("CARGO_PKG_VERSION"),
                "to_version": to_ver,
                "status": status_rec,
            })),
        ));
    }

    let Some(slot) = slot else {
        return Err(fail(
            StatusCode::NOT_FOUND,
            "No rollback slot available to restore",
        ));
    };

    let effective_core_only = req.core_only || slot.core_only;
    let home_for_runner = home.clone();
    let (install_dir, runner_exe) =
        tokio::task::spawn_blocking(move || stage_rollback_runner(&home_for_runner))
            .await
            .map_err(|e| {
                fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &format!("Rollback staging failed: {e}"),
                )
            })?
            .map_err(|e| {
                fail(
                    StatusCode::INTERNAL_SERVER_ERROR,
                    &sanitize_error_summary(&e),
                )
            })?;

    let status_rec = UpgradeStatusRecord::new(
        UpgradeOperation::Rollback,
        UpgradePhase::Swapping,
        env!("CARGO_PKG_VERSION"),
        Some(slot.from_version.clone()),
        effective_core_only,
        Some("rollback-slot".to_owned()),
    );
    let home_for_status = home.clone();
    let rec_for_status = status_rec.clone();
    let _ = tokio::task::spawn_blocking(move || {
        write_upgrade_status(&home_for_status, &rec_for_status)
    })
    .await;

    audit(
        &admin,
        "service.rollback",
        if effective_core_only { "core" } else { "full" },
    )
    .await;

    let lease_until = guard.arm_detached_lease(now_lease_ms(), UPGRADE_LEASE_MS);
    let gate = admin.service_ops.clone();
    let no_restart = req.no_restart;
    let mut rec_for_err = status_rec.clone();

    let runner_for_cleanup = runner_exe.clone();
    tokio::spawn(async move {
        tokio::time::sleep(Duration::from_millis(SERVICE_GRACE_DELAY_MS)).await;
        let spawn_res = tokio::task::spawn_blocking(move || -> Result<()> {
            let mut cmd = build_detached_rollback_command(
                &runner_exe,
                &install_dir,
                &home_dir,
                &config_file,
                effective_core_only,
                no_restart,
            );
            cmd.spawn()
                .context("Failed to spawn detached rollback worker")?;
            Ok(())
        })
        .await;
        let err_msg = match spawn_res {
            Ok(Ok(())) => None,
            Ok(Err(e)) => Some(sanitize_error_summary(&e)),
            Err(e) => Some(format!("Detached rollback task join error: {e}")),
        };
        if let Some(msg) = err_msg {
            eprintln!("Admin detached rollback spawn failed: {msg}");
            let _ = fs::remove_file(&runner_for_cleanup);
            rec_for_err.transition(UpgradePhase::Failed, Some(msg), None);
            let _ = tokio::task::spawn_blocking(move || write_upgrade_status(&home, &rec_for_err))
                .await;
            gate.release_detached_lease(lease_until);
        }
    });

    Ok((
        StatusCode::ACCEPTED,
        Json(json!({
            "ok": true,
            "rolling_back": true,
            "core_only": effective_core_only,
            "from_version": status_rec.from_version,
            "to_version": status_rec.to_version,
            "status": status_rec,
        })),
    ))
}

pub(super) async fn upgrade_status(State(admin): State<Admin>) -> ApiResult {
    let home = ReachHome::new(admin.hand.config.home_dir.clone());
    let (status, rollback_slot, lock_active) = tokio::task::spawn_blocking(move || {
        let status = read_upgrade_status(&home);
        let rollback_slot = current_install_dir()
            .as_deref()
            .and_then(read_rollback_slot_summary);
        let lock_active = is_upgrade_active(&home);
        (status, rollback_slot, lock_active)
    })
    .await
    .unwrap_or((None, None, false));

    let active = lock_active || admin.service_ops.is_busy(now_lease_ms());
    let stale_in_progress = status
        .as_ref()
        .is_some_and(|rec| rec.phase.is_in_progress())
        && !active;

    Ok(Json(json!({
        "current_version": env!("CARGO_PKG_VERSION"),
        "active": active,
        "stale_in_progress": stale_in_progress,
        "rollback_available": rollback_slot.is_some(),
        "rollback_slot": rollback_slot,
        "status": status,
    })))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn service_op_gate_enforces_in_flight_and_detached_lease_and_recovery() {
        let gate = Arc::new(ServiceOpGate::default());
        assert!(!gate.is_busy(1_000));

        // 1. In-flight guard blocks concurrent acquisitions and releases cleanly on drop.
        let g1 = gate.try_begin(1_000).expect("acquire g1");
        assert!(gate.is_busy(1_000));
        assert!(gate.try_begin(1_000).is_none());
        drop(g1);
        assert!(!gate.is_busy(1_000));

        // 2. Armed detached lease blocks until expiration and allows retry after timeout.
        let g2 = gate.try_begin(2_000).expect("acquire g2");
        let until = g2.arm_detached_lease(2_000, RESTART_LEASE_MS);
        assert_eq!(until, 2_000 + RESTART_LEASE_MS);
        assert!(gate.is_busy(2_000 + RESTART_LEASE_MS - 1));
        assert!(gate.try_begin(2_000 + RESTART_LEASE_MS - 1).is_none());
        assert!(!gate.is_busy(2_000 + RESTART_LEASE_MS));
        let g3 = gate
            .try_begin(2_000 + RESTART_LEASE_MS)
            .expect("retry after lease expiry");
        drop(g3);

        // 3. Explicit release clears matching detached lease token.
        let g4 = gate.try_begin(50_000).expect("acquire g4");
        let token = g4.arm_detached_lease(50_000, UPGRADE_LEASE_MS);
        assert!(gate.is_busy(50_001));
        gate.release_detached_lease(token);
        assert!(!gate.is_busy(50_001));
    }

    #[test]
    fn validate_upgrade_request_defaults_core_only_true_and_rejects_bad_inputs() {
        let ok = validate_upgrade_request(UpgradeRequest::default()).expect("default valid");
        assert!(ok.core_only);
        assert!(!ok.no_restart);
        assert_eq!(ok.repo, DEFAULT_UPGRADE_REPO);

        assert!(
            validate_upgrade_request(UpgradeRequest {
                version: Some("../evil".to_owned()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate_upgrade_request(UpgradeRequest {
                repo: Some("bad/repo/extra".to_owned()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate_upgrade_request(UpgradeRequest {
                sha256: Some("xyz".to_owned()),
                ..Default::default()
            })
            .is_err()
        );
        assert!(
            validate_upgrade_request(UpgradeRequest {
                file: Some("relative/pkg.zip".to_owned()),
                ..Default::default()
            })
            .is_err()
        );
    }
}
