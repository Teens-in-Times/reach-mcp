//! Deterministic argument normalization, upper-bound clamping, path pre-cleaning,
//! and dialect-aware unknown-field recovery hints for `Operation::decode` / `Operation::decode_str`.
use crate::{
    auth::Principal,
    error::{Failure, Result},
    operation::{Operation, OperationKind, dialect::DialectKind},
};
use serde::Deserialize;
use serde_json::Value;
mod aliases;
mod errors;
mod paths;
#[cfg(test)]
mod tests;

use aliases::{clamp_upper_bounds, normalize_aliases_for_dialect};
pub use errors::{enrich_decode_failure_for_dialect, enrich_outer_decode_failure_for_dialect};
#[cfg(test)]
use paths::clean_path;
use paths::clean_paths;

/// Counters emitted by argument normalization (must not depend on `crate::audit`).
#[derive(Debug, Default, Clone, PartialEq, Eq)]
pub struct NormalizeStats {
    pub dialect_hits: u64,
    pub alias_rewrites: u64,
    pub bound_clamps: u64,
    pub rewritten_keys: Vec<String>,
    pub clamped_keys: Vec<&'static str>,
}

impl NormalizeStats {
    pub(super) fn record_alias(&mut self, key: &str) {
        self.alias_rewrites += 1;
        self.rewritten_keys.push(key.to_owned());
    }

    pub(super) fn record_clamp(&mut self, key: &'static str) {
        self.bound_clamps += 1;
        if !self.clamped_keys.contains(&key) {
            self.clamped_keys.push(key);
        }
    }

    pub(super) fn record_key_for_dialect(
        &mut self,
        op: OperationKind,
        dialect: DialectKind,
        key: &str,
    ) {
        if dialect.overlay().is_active_inner_native(op, key) {
            self.dialect_hits += 1;
        } else {
            self.record_alias(key);
        }
    }
}

fn fmt_decode_err<E: std::fmt::Display>(
    op_name: &str,
    dialect: DialectKind,
    err: serde_path_to_error::Error<E>,
) -> Failure {
    let path = err.path().to_string();
    let inner = err.into_inner();
    let failure = if path.is_empty() || path == "." {
        Failure::invalid(inner.to_string())
    } else {
        Failure::invalid(format!("{path}: {inner}"))
    };
    enrich_decode_failure_for_dialect(op_name, dialect, failure)
}

fn decode_value<T: serde::de::DeserializeOwned>(
    kind: OperationKind,
    dialect: DialectKind,
    args: Value,
) -> Result<(T, NormalizeStats)> {
    let op_name = kind.as_str();
    let (args, stats) = normalize_args_with_stats_for_dialect(kind, dialect, args)?;
    let decoded =
        serde_path_to_error::deserialize(args).map_err(|e| fmt_decode_err(op_name, dialect, e))?;
    Ok((decoded, stats))
}

fn unknown_or_removed_op_error(name: &str) -> Failure {
    match name.trim().to_ascii_lowercase().as_str() {
        "git" => Failure::invalid(
            "Unknown operation `git` (removed in v0.4.12); run git via `tools.shell(\"git ...\")` instead",
        ),
        "apply_patch" | "applypatch" | "patch" => Failure::invalid(
            "Unknown operation `apply_patch` (removed in v0.4.12); use `tools.edit({ path, old_string, new_string })` or `edits: [...]` instead",
        ),
        "rename" | "mv" | "move" => Failure::invalid(
            "Unknown operation `rename` (removed in v0.4.12); move/rename files via `tools.shell` or `tools.write` + `tools.delete` instead",
        ),
        _ => Failure::invalid("Unknown operation"),
    }
}

fn decode_json_str<T: serde::de::DeserializeOwned>(
    kind: OperationKind,
    dialect: DialectKind,
    args: &str,
) -> Result<(T, NormalizeStats)> {
    let mut de = serde_json::Deserializer::from_str(args);
    let value = Value::deserialize(&mut de).map_err(|e| Failure::invalid(e.to_string()))?;
    de.end().map_err(|e| Failure::invalid(e.to_string()))?;
    decode_value(kind, dialect, value)
}

impl Operation {
    pub fn decode(name: &str, args: Value) -> Result<Self> {
        Self::decode_with_stats(name, args).map(|(op, _)| op)
    }

    pub fn decode_with_stats(name: &str, args: Value) -> Result<(Self, NormalizeStats)> {
        Self::decode_with_stats_for_dialect(name, DialectKind::Canonical, args)
    }

    pub fn decode_for_principal(
        p: &Principal,
        name: &str,
        args: Value,
    ) -> Result<(Self, NormalizeStats)> {
        Self::decode_with_stats_for_dialect(name, p.dialect, args)
    }

    pub fn decode_with_stats_for_dialect(
        name: &str,
        dialect: DialectKind,
        args: Value,
    ) -> Result<(Self, NormalizeStats)> {
        let Some(kind) = OperationKind::from_name(name) else {
            return Err(unknown_or_removed_op_error(name));
        };
        Self::decode_kind_with_stats_for_dialect(kind, dialect, args)
    }

    pub fn decode_pre_normalized(kind: OperationKind, normalized_args: Value) -> Result<Self> {
        Self::decode_pre_normalized_for_dialect(kind, DialectKind::Canonical, normalized_args)
    }

    pub fn decode_pre_normalized_for_dialect(
        kind: OperationKind,
        dialect: DialectKind,
        normalized_args: Value,
    ) -> Result<Self> {
        let op_name = kind.as_str();
        macro_rules! dec_pre {
            ($variant:ident) => {{
                let v = serde_path_to_error::deserialize(normalized_args)
                    .map_err(|e| fmt_decode_err(op_name, dialect, e))?;
                Ok(Self::$variant(v))
            }};
        }
        match kind {
            OperationKind::Read => dec_pre!(Read),
            OperationKind::Glob => dec_pre!(Glob),
            OperationKind::Grep => dec_pre!(Grep),
            OperationKind::Shell => dec_pre!(Shell),
            OperationKind::ProcOpen => dec_pre!(ProcOpen),
            OperationKind::ProcRead => dec_pre!(ProcRead),
            OperationKind::ProcSend => dec_pre!(ProcSend),
            OperationKind::Recover => dec_pre!(Recover),
            OperationKind::Info => dec_pre!(Info),
            OperationKind::Transfer => dec_pre!(Transfer),
            OperationKind::Write => dec_pre!(Write),
            OperationKind::Edit => dec_pre!(Edit),
            OperationKind::Delete => dec_pre!(Delete),
        }
    }

    pub fn decode_kind_with_stats(
        kind: OperationKind,
        args: Value,
    ) -> Result<(Self, NormalizeStats)> {
        Self::decode_kind_with_stats_for_dialect(kind, DialectKind::Canonical, args)
    }

    pub fn decode_kind_with_stats_for_dialect(
        kind: OperationKind,
        dialect: DialectKind,
        args: Value,
    ) -> Result<(Self, NormalizeStats)> {
        let (norm, stats) = normalize_args_with_stats_for_dialect(kind, dialect, args)?;
        let op = Self::decode_pre_normalized_for_dialect(kind, dialect, norm)?;
        Ok((op, stats))
    }

    pub fn decode_str(name: &str, args: &str) -> Result<Self> {
        Self::decode_str_with_stats(name, args).map(|(op, _)| op)
    }

    pub fn decode_str_with_stats(name: &str, args: &str) -> Result<(Self, NormalizeStats)> {
        Self::decode_str_with_stats_for_dialect(name, DialectKind::Canonical, args)
    }

    pub fn decode_str_for_principal(
        p: &Principal,
        name: &str,
        args: &str,
    ) -> Result<(Self, NormalizeStats)> {
        Self::decode_str_with_stats_for_dialect(name, p.dialect, args)
    }

    pub fn decode_str_with_stats_for_dialect(
        name: &str,
        dialect: DialectKind,
        args: &str,
    ) -> Result<(Self, NormalizeStats)> {
        let Some(kind) = OperationKind::from_name(name) else {
            return Err(unknown_or_removed_op_error(name));
        };
        macro_rules! dec {
            ($variant:ident) => {{
                let (v, stats) = decode_json_str(kind, dialect, args)?;
                Ok((Self::$variant(v), stats))
            }};
        }
        match kind {
            OperationKind::Read => dec!(Read),
            OperationKind::Glob => dec!(Glob),
            OperationKind::Grep => dec!(Grep),
            OperationKind::Shell => dec!(Shell),
            OperationKind::ProcOpen => dec!(ProcOpen),
            OperationKind::ProcRead => dec!(ProcRead),
            OperationKind::ProcSend => dec!(ProcSend),
            OperationKind::Recover => dec!(Recover),
            OperationKind::Info => dec!(Info),
            OperationKind::Transfer => dec!(Transfer),
            OperationKind::Write => dec!(Write),
            OperationKind::Edit => dec!(Edit),
            OperationKind::Delete => dec!(Delete),
        }
    }
}

/// Normalize raw JSON arguments for a known operation under `dialect` before strict serde deserialization.
pub fn normalize_args_with_stats_for_dialect(
    kind: OperationKind,
    dialect: DialectKind,
    mut args: Value,
) -> Result<(Value, NormalizeStats)> {
    let mut stats = NormalizeStats::default();
    let Some(map) = args.as_object_mut() else {
        return Ok((args, stats));
    };

    normalize_aliases_for_dialect(kind, dialect, map, &mut stats)?;
    clamp_upper_bounds(kind, map, &mut stats);
    clean_paths(kind, map);

    Ok((args, stats))
}
