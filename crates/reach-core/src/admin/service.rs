//! Self-restart, two-phase transactional upgrade, and rollback endpoints & command staging.

use super::{Admin, ApiError, ApiResult, audit, fail};
use crate::{
    auth::ensure_private_dir,
    config::ReachHome,
    ops::{
        connect_bridge::{format_cmd_detail, hidden_cmd, run_cmd_with_timeout},
        upgrade_status::{
            DEFAULT_UPGRADE_REPO, STAGED_MANIFEST_SCHEMA_VERSION, StagedUpgradeManifest,
            UpgradeOperation, UpgradePhase, UpgradeStatusRecord, is_regular_non_symlink,
            is_upgrade_active, read_rollback_slot_summary, read_upgrade_status,
            sanitize_error_summary, validate_github_repo, validate_release_tag,
            validate_sha256_hex, write_upgrade_status,
        },
    },
    util::{now_ms, now_secs},
};
use anyhow::{Context, Result};
use axum::{
    Json,
    extract::{Query, State},
    http::StatusCode,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use std::{
    fs,
    path::{Path, PathBuf},
    process::{Command, Stdio},
    sync::{
        Arc, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};

pub(super) type RestartHook = Arc<dyn Fn() + Send + Sync>;
pub(super) type UpgradeHook = Arc<dyn Fn(ValidatedUpgradeRequest) -> Result<String> + Send + Sync>;
pub(super) type RollbackHook = Arc<dyn Fn(bool, bool) + Send + Sync>;

pub(super) const DEFAULT_SERVICE_GRACE_DELAY_MS: u64 = 250;
const RESTART_LEASE_MS: u64 = 30_000;
const UPGRADE_LEASE_MS: u64 = 120_000;
const RELEASE_CHECK_TTL_MS: u64 = 5 * 60 * 1000;
const RELEASE_CHECK_TIMEOUT: Duration = Duration::from_secs(20);
const RELEASE_CHECK_MAX_BYTES: usize = 512 * 1024;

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
    let grace_delay = admin.service_grace_delay;

    tokio::spawn(async move {
        tokio::time::sleep(grace_delay).await;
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
        let grace_delay = admin.service_grace_delay;
        tokio::spawn(async move {
            tokio::time::sleep(grace_delay).await;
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

    let grace_delay = admin.service_grace_delay;
    tokio::spawn(async move {
        tokio::time::sleep(grace_delay).await;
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
        let grace_delay = admin.service_grace_delay;
        tokio::spawn(async move {
            tokio::time::sleep(grace_delay).await;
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
    let grace_delay = admin.service_grace_delay;
    tokio::spawn(async move {
        tokio::time::sleep(grace_delay).await;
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

#[derive(Debug, Default, Deserialize)]
pub(super) struct UpgradeCheckQuery {
    #[serde(default)]
    force: bool,
    repo: Option<String>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
struct ReleaseCheckInfo {
    current_version: String,
    latest_version: String,
    latest_tag: String,
    update_available: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    published_at: Option<String>,
    release_url: String,
    repo: String,
    checked_at_ms: u64,
    cached: bool,
}

#[derive(Deserialize)]
struct GithubLatestReleasePayload {
    tag_name: String,
    #[serde(default)]
    html_url: Option<String>,
    #[serde(default)]
    published_at: Option<String>,
}

type ReleaseCacheEntry = (String, u64, ReleaseCheckInfo);

fn release_check_cache() -> &'static Mutex<Option<ReleaseCacheEntry>> {
    static CACHE: OnceLock<Mutex<Option<ReleaseCacheEntry>>> = OnceLock::new();
    CACHE.get_or_init(|| Mutex::new(None))
}

fn parse_semver_key(raw: &str) -> Option<(u64, u64, u64, bool)> {
    let trimmed = raw.trim().trim_start_matches(['v', 'V']);
    if trimmed.is_empty() {
        return None;
    }
    let without_build = trimmed.split('+').next().unwrap_or(trimmed);
    let (core, has_pre) = match without_build.split_once('-') {
        Some((c, _)) => (c, true),
        None => (without_build, false),
    };
    let mut parts = core.split('.');
    let major = parts.next()?.parse::<u64>().ok()?;
    let minor = parts.next()?.parse::<u64>().ok()?;
    let patch = parts.next()?.parse::<u64>().ok()?;
    if parts.next().is_some() {
        return None;
    }
    Some((major, minor, patch, !has_pre))
}

fn is_newer_version(current: &str, latest: &str) -> bool {
    match (parse_semver_key(current), parse_semver_key(latest)) {
        (Some(cur), Some(lat)) => lat > cur,
        _ => {
            let c = current.trim().trim_start_matches(['v', 'V']);
            let l = latest.trim().trim_start_matches(['v', 'V']);
            !l.is_empty() && l != c
        }
    }
}

fn parse_github_release_json(
    raw: &str,
    current: &str,
    repo: &str,
    checked_at_ms: u64,
) -> Result<ReleaseCheckInfo> {
    let parsed: GithubLatestReleasePayload =
        serde_json::from_str(raw).context("Invalid GitHub release payload")?;
    let tag = parsed.tag_name.trim().to_owned();
    validate_release_tag(&tag).context("Invalid release tag from GitHub")?;
    let latest_version = tag.trim_start_matches(['v', 'V']).to_owned();
    let expected_prefix = format!("https://github.com/{repo}/");
    let release_url = parsed
        .html_url
        .as_deref()
        .map(str::trim)
        .filter(|u| u.starts_with(&expected_prefix))
        .map(str::to_owned)
        .unwrap_or_else(|| format!("https://github.com/{repo}/releases/tag/{tag}"));
    let published_at = parsed
        .published_at
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty() && s.len() <= 40)
        .map(str::to_owned);
    Ok(ReleaseCheckInfo {
        current_version: current.to_owned(),
        update_available: is_newer_version(current, &latest_version),
        latest_version,
        latest_tag: tag,
        published_at,
        release_url,
        repo: repo.to_owned(),
        checked_at_ms,
        cached: false,
    })
}

fn fetch_latest_github_release(
    repo: &str,
    current: &str,
    checked_at_ms: u64,
) -> Result<ReleaseCheckInfo> {
    let api_url = format!("https://api.github.com/repos/{repo}/releases/latest");
    #[cfg(windows)]
    let mut cmd = crate::ops::connect_bridge::windows_system32_cmd("curl.exe");
    #[cfg(not(windows))]
    let mut cmd = hidden_cmd(Path::new("curl"));
    cmd.args([
        "-fsSL",
        "--proto",
        "=https",
        "--proto-redir",
        "=https",
        "--connect-timeout",
        "10",
        "--max-time",
        "18",
        "--max-filesize",
        "2097152",
        "-H",
        "Accept: application/vnd.github+json",
        "-H",
        "User-Agent: reach-self-upgrade",
        "--",
        &api_url,
    ]);
    let out = run_cmd_with_timeout(cmd, RELEASE_CHECK_TIMEOUT, RELEASE_CHECK_MAX_BYTES)
        .context("Failed to query GitHub Releases")?;
    if !out.status.success() {
        let detail = format_cmd_detail(&out.stdout, &out.stderr);
        if detail.is_empty() {
            anyhow::bail!("GitHub release check failed (exit {:?})", out.status.code());
        }
        anyhow::bail!("GitHub release check failed: {detail}");
    }
    let body = String::from_utf8_lossy(&out.stdout);
    parse_github_release_json(&body, current, repo, checked_at_ms)
}

pub(super) async fn upgrade_check(Query(q): Query<UpgradeCheckQuery>) -> ApiResult {
    let repo = match q.repo.as_deref().map(str::trim).filter(|s| !s.is_empty()) {
        Some(r) => {
            if let Err(err) = validate_github_repo(r) {
                return Err(fail(StatusCode::BAD_REQUEST, &sanitize_error_summary(&err)));
            }
            r.to_owned()
        }
        None => DEFAULT_UPGRADE_REPO.to_owned(),
    };
    let checked_at_ms = now_ms();
    if !q.force
        && let Ok(guard) = release_check_cache().lock()
        && let Some((cached_repo, cached_at, info)) = guard.as_ref()
        && *cached_repo == repo
        && checked_at_ms.saturating_sub(*cached_at) < RELEASE_CHECK_TTL_MS
    {
        let mut resp = info.clone();
        resp.cached = true;
        return Ok(Json(
            serde_json::to_value(resp).unwrap_or_else(|_| json!({})),
        ));
    }

    let current = env!("CARGO_PKG_VERSION").to_owned();
    let repo_bg = repo.clone();
    let fetched = tokio::task::spawn_blocking(move || {
        fetch_latest_github_release(&repo_bg, &current, checked_at_ms)
    })
    .await
    .map_err(|e| fail(StatusCode::INTERNAL_SERVER_ERROR, &e.to_string()))?;

    match fetched {
        Ok(info) => {
            if let Ok(mut guard) = release_check_cache().lock() {
                *guard = Some((repo, checked_at_ms, info.clone()));
            }
            Ok(Json(
                serde_json::to_value(info).unwrap_or_else(|_| json!({})),
            ))
        }
        Err(err) => Err(fail(StatusCode::BAD_GATEWAY, &sanitize_error_summary(&err))),
    }
}

const STAGE_UPGRADE_TIMEOUT: Duration = Duration::from_secs(180);
const STAGE_CMD_MAX_OUTPUT_BYTES: usize = 64 * 1024;

#[cfg(windows)]
const DETACHED_PROCESS: u32 = 0x0000_0008;
#[cfg(windows)]
const CREATE_NEW_PROCESS_GROUP: u32 = 0x0000_0200;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct ValidatedUpgradeRequest {
    pub(crate) version: Option<String>,
    pub(crate) repo: String,
    pub(crate) file: Option<PathBuf>,
    pub(crate) sha256: Option<String>,
    pub(crate) core_only: bool,
    pub(crate) no_restart: bool,
}

pub(super) fn current_install_dir() -> Option<PathBuf> {
    std::env::current_exe()
        .ok()
        .and_then(|p| p.parent().map(Path::to_path_buf))
}

fn apply_home_or_config_args(cmd: &mut Command, home_dir: &Path, config_file: &Path) {
    let default_cfg = ReachHome::new(home_dir.to_path_buf()).config_file();
    if !config_file.as_os_str().is_empty() && config_file != default_cfg {
        cmd.arg("--config").arg(config_file);
    } else {
        cmd.arg("--home").arg(home_dir);
    }
}

fn configure_detached_process(cmd: &mut Command) {
    cmd.stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    #[cfg(windows)]
    {
        use std::os::windows::process::CommandExt;
        // DETACHED_PROCESS and CREATE_NO_WINDOW are mutually exclusive on Windows (Win32 Error 87).
        cmd.creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP);
    }
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
    }
}

pub(super) fn build_restart_command(exe: &Path, home_dir: &Path, config_file: &Path) -> Command {
    let mut cmd = Command::new(exe);
    apply_home_or_config_args(&mut cmd, home_dir, config_file);
    cmd.arg("restart");
    configure_detached_process(&mut cmd);
    cmd
}

pub(super) fn build_stage_upgrade_command(
    exe: &Path,
    home_dir: &Path,
    config_file: &Path,
    req: &ValidatedUpgradeRequest,
) -> Command {
    let mut cmd = hidden_cmd(exe);
    apply_home_or_config_args(&mut cmd, home_dir, config_file);
    cmd.arg("upgrade")
        .arg("--stage-only")
        .arg("--require-sha256");
    if req.core_only {
        cmd.arg("--core-only");
    }
    if let Some(ref version) = req.version {
        cmd.arg("--version").arg(version);
    }
    if let Some(ref file) = req.file {
        cmd.arg("--file").arg(file);
    } else {
        cmd.arg("--repo").arg(&req.repo);
    }
    if let Some(ref sha256) = req.sha256 {
        cmd.arg("--sha256").arg(sha256);
    }
    cmd
}

fn build_detached_upgrade_command(
    manifest: &StagedUpgradeManifest,
    home_dir: &Path,
    config_file: &Path,
    no_restart: bool,
) -> Command {
    let mut cmd = Command::new(&manifest.runner_exe);
    apply_home_or_config_args(&mut cmd, home_dir, config_file);
    cmd.arg("upgrade")
        .arg("--file")
        .arg(&manifest.staged_archive)
        .arg("--sha256")
        .arg(&manifest.sha256)
        .arg("--version")
        .arg(&manifest.target_version)
        .arg("--install-dir")
        .arg(&manifest.install_dir)
        .arg("--require-sha256")
        .arg("--cleanup-staged-archive");
    if manifest.core_only {
        cmd.arg("--core-only");
    }
    if no_restart {
        cmd.arg("--no-restart");
    }
    configure_detached_process(&mut cmd);
    cmd
}

fn build_detached_rollback_command(
    runner_exe: &Path,
    install_dir: &Path,
    home_dir: &Path,
    config_file: &Path,
    core_only: bool,
    no_restart: bool,
) -> Command {
    let mut cmd = Command::new(runner_exe);
    apply_home_or_config_args(&mut cmd, home_dir, config_file);
    cmd.arg("rollback").arg("--install-dir").arg(install_dir);
    if core_only {
        cmd.arg("--core-only");
    }
    if no_restart {
        cmd.arg("--no-restart");
    }
    configure_detached_process(&mut cmd);
    cmd
}

fn spawn_detached_restart(home_dir: PathBuf, config_file: PathBuf) -> bool {
    let Ok(exe) = std::env::current_exe() else {
        eprintln!("Admin restart failed: cannot locate current executable");
        return false;
    };
    let mut cmd = build_restart_command(&exe, &home_dir, &config_file);
    if let Err(err) = cmd.spawn() {
        eprintln!("Admin restart spawn failed: {err}");
        return false;
    }
    true
}

#[derive(Debug)]
enum StagePhaseError {
    BadRequest(String),
    BadGateway(String),
    Internal(String),
}

impl StagePhaseError {
    pub(super) fn into_api_error(self) -> ApiError {
        match self {
            Self::BadRequest(msg) => fail(StatusCode::BAD_REQUEST, &msg),
            Self::BadGateway(msg) => fail(StatusCode::BAD_GATEWAY, &msg),
            Self::Internal(msg) => fail(StatusCode::INTERNAL_SERVER_ERROR, &msg),
        }
    }
}

fn is_strictly_contained_regular_file(root: &Path, candidate: &Path) -> bool {
    if candidate
        .components()
        .any(|c| matches!(c, std::path::Component::ParentDir))
    {
        return false;
    }
    if !is_regular_non_symlink(candidate) {
        return false;
    }
    let Ok(canon_root) = fs::canonicalize(root) else {
        return false;
    };
    let Ok(canon_cand) = fs::canonicalize(candidate) else {
        return false;
    };
    canon_cand.starts_with(&canon_root)
}

fn classify_stage_exit_error(detail: &str, is_remote: bool) -> StagePhaseError {
    let lower = detail.to_ascii_lowercase();
    let msg = sanitize_error_summary(&anyhow::anyhow!("Upgrade staging failed: {detail}"));
    if is_remote
        && (lower.contains("github releases api")
            || lower.contains("download failed")
            || lower.contains("failed to execute curl")
            || lower.contains("timed out"))
    {
        StagePhaseError::BadGateway(msg)
    } else if lower.contains("is not writable")
        || lower.contains("cannot determine current executable")
        || lower.contains("failed to stage detached upgrade runner")
        || lower.contains("failed to create private state dir")
    {
        StagePhaseError::Internal(msg)
    } else {
        StagePhaseError::BadRequest(msg)
    }
}

fn run_stage_upgrade_phase1(
    home_dir: &Path,
    config_file: &Path,
    req: &ValidatedUpgradeRequest,
) -> std::result::Result<StagedUpgradeManifest, StagePhaseError> {
    let exe = std::env::current_exe()
        .context("Cannot locate current executable")
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;
    let expected_install_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .context("Cannot determine current executable install directory")
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;
    let cmd = build_stage_upgrade_command(&exe, home_dir, config_file, req);
    let out = run_cmd_with_timeout(cmd, STAGE_UPGRADE_TIMEOUT, STAGE_CMD_MAX_OUTPUT_BYTES)
        .map_err(|e| {
            let summary = sanitize_error_summary(&e);
            if summary.to_ascii_lowercase().contains("timed out") {
                StagePhaseError::BadGateway(summary)
            } else {
                StagePhaseError::Internal(summary)
            }
        })?;
    if !out.status.success() {
        let detail = format_cmd_detail(&out.stdout, &out.stderr);
        return Err(classify_stage_exit_error(&detail, req.file.is_none()));
    }
    let stdout_text = String::from_utf8_lossy(&out.stdout);
    let manifest_line = stdout_text
        .lines()
        .rev()
        .find(|line| !line.trim().is_empty())
        .context("Upgrade staging returned empty manifest")
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;
    let manifest: StagedUpgradeManifest = serde_json::from_str(manifest_line.trim())
        .context("Failed to parse staged upgrade manifest")
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;

    // Defense-in-depth validation of staged artifacts before handing off to detached Phase 2.
    let home = ReachHome::new(home_dir.to_path_buf());
    let staging_root = home.upgrade_staging_dir();
    if manifest.schema_version != STAGED_MANIFEST_SCHEMA_VERSION {
        return Err(StagePhaseError::Internal(format!(
            "Unsupported staged upgrade manifest schema version {}",
            manifest.schema_version
        )));
    }
    validate_sha256_hex(&manifest.sha256)
        .map_err(|e| StagePhaseError::Internal(sanitize_error_summary(&e)))?;
    if !is_strictly_contained_regular_file(&staging_root, &manifest.staged_archive) {
        return Err(StagePhaseError::Internal(
            "Staged archive path failed canonical staging containment check".to_owned(),
        ));
    }
    if !is_strictly_contained_regular_file(&staging_root, &manifest.runner_exe) {
        return Err(StagePhaseError::Internal(
            "Staged runner path failed canonical staging containment check".to_owned(),
        ));
    }
    let canon_manifest_dir = fs::canonicalize(&manifest.install_dir)
        .map_err(|e| StagePhaseError::Internal(format!("Invalid staged install dir: {e}")))?;
    let canon_expected_dir = fs::canonicalize(&expected_install_dir)
        .map_err(|e| StagePhaseError::Internal(format!("Invalid active install dir: {e}")))?;
    if canon_manifest_dir != canon_expected_dir {
        return Err(StagePhaseError::Internal(
            "Staged install directory does not match active executable directory".to_owned(),
        ));
    }
    Ok(manifest)
}

fn stage_rollback_runner(home: &ReachHome) -> Result<(PathBuf, PathBuf)> {
    let exe = std::env::current_exe().context("Cannot locate current executable")?;
    let install_dir = exe
        .parent()
        .map(Path::to_path_buf)
        .context("Cannot determine current executable install directory")?;
    let staging_dir = home.upgrade_staging_dir();
    ensure_private_dir(&staging_dir).with_context(|| {
        format!(
            "Failed to create private staging dir {}",
            staging_dir.display()
        )
    })?;
    let ext = if cfg!(windows) { ".exe" } else { "" };
    let runner = staging_dir.join(format!(
        "runner-rb-{}-{}{ext}",
        now_secs(),
        std::process::id()
    ));
    fs::copy(&exe, &runner).with_context(|| {
        format!(
            "Failed to stage detached rollback runner to {}",
            runner.display()
        )
    })?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(&runner, fs::Permissions::from_mode(0o700))
            .context("Failed to mark staged rollback runner executable")?;
    }
    Ok((install_dir, runner))
}

#[cfg(test)]
mod service_api_tests {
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

#[cfg(test)]
mod service_cmds_tests {
    use super::*;
    use crate::ops::upgrade_status::DEFAULT_UPGRADE_REPO;

    #[test]
    fn build_restart_command_propagates_non_default_config_path() {
        let exe = Path::new("/usr/local/bin/reach");
        let home = Path::new("/tmp/reach-home");
        let custom_cfg = Path::new("/tmp/reach-home/alt.json");
        let cmd = build_restart_command(exe, home, custom_cfg);
        let args: Vec<String> = cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            args,
            vec!["--config", "/tmp/reach-home/alt.json", "restart"]
        );

        let default_cfg = home.join("config.json");
        let cmd2 = build_restart_command(exe, home, &default_cfg);
        let args2: Vec<String> = cmd2
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(args2, vec!["--home", "/tmp/reach-home", "restart"]);
    }

    #[test]
    fn build_upgrade_and_rollback_commands_propagate_flags_and_install_dir() {
        let home = Path::new("/tmp/reach-home");
        let default_cfg = home.join("config.json");
        let sha = "a".repeat(64);
        let req = ValidatedUpgradeRequest {
            version: Some("v0.4.7".to_owned()),
            repo: DEFAULT_UPGRADE_REPO.to_owned(),
            file: None,
            sha256: Some(sha.clone()),
            core_only: true,
            no_restart: false,
        };
        let stage_cmd =
            build_stage_upgrade_command(Path::new("/bin/reach"), home, &default_cfg, &req);
        let stage_args: Vec<String> = stage_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            stage_args,
            vec![
                "--home",
                "/tmp/reach-home",
                "upgrade",
                "--stage-only",
                "--require-sha256",
                "--core-only",
                "--version",
                "v0.4.7",
                "--repo",
                DEFAULT_UPGRADE_REPO,
                "--sha256",
                &sha,
            ]
        );

        let manifest = StagedUpgradeManifest {
            schema_version: STAGED_MANIFEST_SCHEMA_VERSION,
            staged_archive: PathBuf::from("/tmp/reach-home/state/upgrade-staging/pkg.tar.gz"),
            sha256: sha.clone(),
            from_version: "0.4.6".to_owned(),
            target_version: "v0.4.7".to_owned(),
            install_dir: PathBuf::from("/opt/reach"),
            runner_exe: PathBuf::from("/tmp/reach-home/state/upgrade-staging/runner"),
            core_only: true,
            source: "github:Teens-in-Times/reach-mcp@v0.4.7".to_owned(),
        };
        let det_cmd = build_detached_upgrade_command(&manifest, home, &default_cfg, true);
        let det_args: Vec<String> = det_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            det_args,
            vec![
                "--home",
                "/tmp/reach-home",
                "upgrade",
                "--file",
                "/tmp/reach-home/state/upgrade-staging/pkg.tar.gz",
                "--sha256",
                &sha,
                "--version",
                "v0.4.7",
                "--install-dir",
                "/opt/reach",
                "--require-sha256",
                "--cleanup-staged-archive",
                "--core-only",
                "--no-restart",
            ]
        );

        let rb_cmd = build_detached_rollback_command(
            Path::new("/tmp/runner"),
            Path::new("/opt/reach"),
            home,
            &default_cfg,
            true,
            false,
        );
        let rb_args: Vec<String> = rb_cmd
            .get_args()
            .map(|a| a.to_string_lossy().into_owned())
            .collect();
        assert_eq!(
            rb_args,
            vec![
                "--home",
                "/tmp/reach-home",
                "rollback",
                "--install-dir",
                "/opt/reach",
                "--core-only",
            ]
        );
    }

    #[test]
    fn staging_containment_rejects_parent_dir_and_outside_files() {
        let tmp = tempfile::tempdir().expect("tempdir");
        let root = tmp.path().join("staging");
        fs::create_dir_all(&root).expect("mkdir staging");
        let inside = root.join("archive.zip");
        let outside = tmp.path().join("outside.zip");
        fs::write(&inside, b"ok").expect("write inside");
        fs::write(&outside, b"bad").expect("write outside");

        assert!(is_strictly_contained_regular_file(&root, &inside));
        assert!(!is_strictly_contained_regular_file(&root, &outside));
        let traversal = root.join("..").join("outside.zip");
        assert!(!is_strictly_contained_regular_file(&root, &traversal));
    }

    #[test]
    fn classify_stage_exit_error_distinguishes_upstream_bad_input_and_internal() {
        assert!(matches!(
            classify_stage_exit_error("GitHub Releases API query failed: 503", true),
            StagePhaseError::BadGateway(_)
        ));
        assert!(matches!(
            classify_stage_exit_error("SHA-256 mismatch for archive.zip", false),
            StagePhaseError::BadRequest(_)
        ));
        assert!(matches!(
            classify_stage_exit_error("Install directory /opt/reach is not writable", true),
            StagePhaseError::Internal(_)
        ));
    }

    #[test]
    fn semver_comparison_detects_upgrades_and_prereleases() {
        assert!(is_newer_version("0.4.15", "0.4.16"));
        assert!(is_newer_version("v0.4.15", "v0.5.0"));
        assert!(is_newer_version("0.4.15-rc.1", "0.4.15"));
        assert!(!is_newer_version("0.4.15", "0.4.15"));
        assert!(!is_newer_version("0.4.15", "0.4.14"));
        assert!(!is_newer_version("0.4.15", "0.4.15-rc.2"));
    }

    #[test]
    fn parse_github_release_json_sanitizes_urls_and_computes_update_flag() {
        let payload = r#"{
            "tag_name": "v0.5.0",
            "html_url": "https://evil.example/phish",
            "published_at": "2026-04-12T10:00:00Z"
        }"#;
        let info = parse_github_release_json(payload, "0.4.15", DEFAULT_UPGRADE_REPO, 1234)
            .expect("valid release payload");
        assert!(info.update_available);
        assert_eq!(info.latest_tag, "v0.5.0");
        assert_eq!(info.latest_version, "0.5.0");
        assert_eq!(
            info.release_url,
            format!("https://github.com/{DEFAULT_UPGRADE_REPO}/releases/tag/v0.5.0")
        );
        assert_eq!(info.published_at.as_deref(), Some("2026-04-12T10:00:00Z"));
        assert_eq!(info.checked_at_ms, 1234);
        assert!(!info.cached);
    }
}
