//! Default working directory resolution helpers for `BasePolicy` and `Policy`.
use std::path::PathBuf;

use crate::error::{Code, Failure, Result};

use super::{
    normalize,
    path_key::path_key,
    rules::{BasePolicy, Policy},
};

impl BasePolicy {
    /// Return `true` when `config.default_cwd` resolves to an existing directory permitted by
    /// `Policy::with_base` (and outside denied/protected paths) for `p`.
    pub fn default_cwd_is_allowed(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> bool {
        Policy::with_base(self, config, p).is_ok_and(|pol| {
            pol.check_canonical(&config.default_cwd)
                .is_ok_and(|canon| canon.is_dir())
        })
    }

    /// Fail-closed execution resolution of the principal's default working directory:
    /// `principal.request_default_cwd` > `principal.default_cwd` > `config.default_cwd`
    /// > (in `Allow` mode) first permitted existing directory in `principal.roots`.
    pub fn resolve_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Result<PathBuf> {
        let pol = Policy::with_base(self, config, p)?;
        pol.resolve_default_cwd(config, p)
    }

    /// Safe display resolution for `initialize` / `tools/list` environment anchors.
    /// Returns `None` if `principal.request_default_cwd` is denied or does not exist
    /// (never leaks rejected paths) or if no permitted existing directory exists.
    pub fn effective_default_cwd_if_allowed(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Option<PathBuf> {
        Policy::with_base(self, config, p)
            .ok()?
            .effective_default_cwd_if_allowed(config, p)
    }

    /// Pick the principal's effective default working directory:
    /// - Resolves in priority order: `principal.request_default_cwd` > `principal.default_cwd`
    ///   > `config.default_cwd` > (in `Allow` mode with non-empty `p.roots`) first permitted
    ///   > existing directory before `p.roots[0]`.
    /// - Never returns a rejected `principal.request_default_cwd`.
    /// - In `Deny` (or `All`) mode, falls back to `config.default_cwd` for signature
    ///   compatibility when no higher-tier directory applies; tool execution still validates
    ///   `cwd` via `check_canonical` (fail-closed). Callers that need to avoid exposing or
    ///   assuming a denied default should use [`Self::resolve_default_cwd`] or
    ///   [`Self::effective_default_cwd_if_allowed`].
    pub fn effective_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> PathBuf {
        if (p.path_mode != crate::types::PathMode::Allow || p.roots.is_empty())
            && p.request_default_cwd.is_none()
            && p.default_cwd.is_none()
        {
            return config.default_cwd.clone();
        }
        match Policy::with_base(self, config, p) {
            Ok(pol) => pol.effective_default_cwd(config, p),
            Err(_) if p.path_mode == crate::types::PathMode::Allow && !p.roots.is_empty() => p
                .roots
                .iter()
                .find(|r| {
                    normalize(r).is_ok_and(|canon| {
                        let key = path_key(&canon);
                        !self.denied.iter().any(|d| d.contains(&key)) && canon.is_dir()
                    })
                })
                .cloned()
                .unwrap_or_else(|| p.roots[0].clone()),
            Err(_) => config.default_cwd.clone(),
        }
    }
}

impl Policy {
    /// Fail-closed execution resolution of the effective default working directory:
    /// 1. `p.request_default_cwd` — if `Some(req)`, MUST pass `check_canonical` and be an
    ///    existing directory, otherwise returns `Err` (never falls back).
    /// 2. `p.default_cwd` — if `Some(cwd)` and permitted existing directory, returns it.
    /// 3. `config.default_cwd` — if permitted existing directory, returns it.
    /// 4. In `Allow` mode, first permitted existing directory in `p.roots`.
    /// 5. Otherwise returns `Err(Code::PermissionDenied)`.
    pub fn resolve_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Result<PathBuf> {
        if let Some(req) = &p.request_default_cwd {
            let canon = self.check_canonical(req)?;
            if !canon.is_dir() {
                return Err(Failure::invalid(
                    "Requested default_cwd does not exist or is not a directory",
                ));
            }
            return Ok(req.clone());
        }
        if let Some(cred_cwd) = &p.default_cwd
            && self
                .check_canonical(cred_cwd)
                .is_ok_and(|canon| canon.is_dir())
        {
            return Ok(cred_cwd.clone());
        }
        if self
            .check_canonical(&config.default_cwd)
            .is_ok_and(|canon| canon.is_dir())
        {
            return Ok(config.default_cwd.clone());
        }
        if p.path_mode == crate::types::PathMode::Allow
            && let Some(root) = p
                .roots
                .iter()
                .find(|r| self.check_canonical(r).is_ok_and(|canon| canon.is_dir()))
        {
            return Ok(root.clone());
        }
        Err(Failure::new(
            Code::PermissionDenied,
            "No accessible default working directory is available for this credential",
            "Pass an explicit allowed path or update the credential's roots / default_cwd.",
        ))
    }

    /// Safe display resolution of the effective default working directory.
    /// - If `p.request_default_cwd` is `Some(req)`: returns `Some(req)` only when `req` passes
    ///   `check_canonical` and is an existing directory; otherwise returns `None` (never leaks
    ///   a rejected or missing requested path).
    /// - Otherwise checks `p.default_cwd`, then `config.default_cwd`, and in `Allow` mode scans
    ///   `p.roots` for the first permitted existing directory.
    /// - In `Deny` (or `All`) mode, returns `None` when neither `p.default_cwd` nor
    ///   `config.default_cwd` is permitted and existing.
    pub fn effective_default_cwd_if_allowed(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> Option<PathBuf> {
        if let Some(req) = &p.request_default_cwd {
            return self
                .check_canonical(req)
                .is_ok_and(|canon| canon.is_dir())
                .then(|| req.clone());
        }
        if let Some(cred_cwd) = &p.default_cwd
            && self
                .check_canonical(cred_cwd)
                .is_ok_and(|canon| canon.is_dir())
        {
            return Some(cred_cwd.clone());
        }
        if self
            .check_canonical(&config.default_cwd)
            .is_ok_and(|canon| canon.is_dir())
        {
            return Some(config.default_cwd.clone());
        }
        if p.path_mode == crate::types::PathMode::Allow {
            return p
                .roots
                .iter()
                .find(|r| self.check_canonical(r).is_ok_and(|canon| canon.is_dir()))
                .cloned();
        }
        None
    }

    /// Pick the principal's effective default working directory using this already-constructed
    /// `Policy`:
    /// - Checks `p.request_default_cwd` (only if permitted existing dir; never returns a denied
    ///   requested path), then `p.default_cwd` (only if permitted existing dir), then
    ///   `config.default_cwd`, and in `Allow` mode scans `p.roots` before falling back to
    ///   `p.roots[0]`.
    /// - In `Deny` (or `All`) mode, falls back to `config.default_cwd` for signature
    ///   compatibility when no higher-tier directory is permitted; tool execution still validates
    ///   `cwd` via `check_canonical` (fail-closed).
    pub fn effective_default_cwd(
        &self,
        config: &crate::Config,
        p: &crate::auth::Principal,
    ) -> PathBuf {
        if let Some(req) = &p.request_default_cwd
            && self.check_canonical(req).is_ok_and(|canon| canon.is_dir())
        {
            return req.clone();
        }
        if let Some(cred_cwd) = &p.default_cwd
            && self
                .check_canonical(cred_cwd)
                .is_ok_and(|canon| canon.is_dir())
        {
            return cred_cwd.clone();
        }
        if p.path_mode != crate::types::PathMode::Allow || p.roots.is_empty() {
            return config.default_cwd.clone();
        }
        if self
            .check_canonical(&config.default_cwd)
            .is_ok_and(|canon| canon.is_dir())
        {
            return config.default_cwd.clone();
        }
        p.roots
            .iter()
            .find(|r| self.check_canonical(r).is_ok_and(|canon| canon.is_dir()))
            .cloned()
            .unwrap_or_else(|| p.roots[0].clone())
    }
}
