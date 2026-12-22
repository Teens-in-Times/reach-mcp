use crate::{
    changes,
    error::{Code, Failure, Result},
};
use std::{
    collections::{BTreeMap, HashMap},
    path::Path,
};

#[derive(Clone, Copy, PartialEq)]
pub(super) enum Kind {
    Add,
    Update,
    Delete,
}

pub(super) fn key(p: &Path) -> String {
    let p = p.to_string_lossy();
    if cfg!(windows) {
        p.replace('/', "\\").to_lowercase()
    } else if cfg!(target_os = "macos") {
        p.to_lowercase()
    } else {
        p.into_owned()
    }
}

pub(super) fn normalize_hash_key(name: &str) -> String {
    let trimmed = name.trim().trim_matches(|c| c == '"' || c == '\'').trim();
    let mut s = trimmed.replace('\\', "/");
    if cfg!(windows)
        && let Some(rest) = s.strip_prefix("//?/")
        && !rest.starts_with("UNC/")
    {
        s = rest.to_owned();
    }
    while let Some(rest) = s.strip_prefix("./") {
        s = rest.to_owned();
    }
    if cfg!(any(windows, target_os = "macos")) {
        s.to_lowercase()
    } else {
        s
    }
}

pub(super) fn lookup_expected<'a>(
    normalized: &'a HashMap<String, &'a str>,
    cwd: &Path,
    canonical_cwd: &Path,
    name: &str,
    path: &Path,
) -> Option<&'a str> {
    normalized
        .get(&normalize_hash_key(name))
        .copied()
        .or_else(|| {
            normalized
                .get(&normalize_hash_key(&path.to_string_lossy()))
                .copied()
        })
        .or_else(|| {
            path.strip_prefix(canonical_cwd)
                .or_else(|_| path.strip_prefix(cwd))
                .ok()
                .and_then(|rel| {
                    normalized
                        .get(&normalize_hash_key(&rel.to_string_lossy()))
                        .copied()
                })
        })
}

pub(super) fn split_inline_hash(raw: &str) -> (&str, Option<&str>) {
    if let Some((path, hash)) = raw.rsplit_once(" @")
        && (crate::changes::SHORT_HASH_LEN..=64).contains(&hash.len())
        && hash.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return (path.trim_end(), Some(hash));
    }
    (raw, None)
}

pub(super) fn build_expected_hash_map(
    expected_sha256: &BTreeMap<String, String>,
) -> Result<HashMap<String, &str>> {
    let mut expected_map = HashMap::with_capacity(expected_sha256.len());
    for (k, v) in expected_sha256 {
        let nk = normalize_hash_key(k);
        if let Some(prev) = expected_map.insert(nk, v.as_str())
            && prev != v.as_str()
        {
            return Err(Failure::invalid(format!(
                "Conflicting expected_sha256 entries for {k}"
            )));
        }
    }
    Ok(expected_map)
}

pub(super) fn verify_target_hash(
    kind: Kind,
    name: &str,
    before: Option<&[u8]>,
    inline_hash: Option<&str>,
    map_hash: Option<&str>,
    provided_hashes: &BTreeMap<String, String>,
) -> Result<()> {
    let expected_hash = match (inline_hash, map_hash) {
        (Some(a), Some(b)) if !a.eq_ignore_ascii_case(b) => {
            return Err(Failure::invalid(format!(
                "Conflicting inline @{a} and expected_sha256 for {name}"
            )));
        }
        (Some(h), _) | (None, Some(h)) => Some(h),
        (None, None) => None,
    };
    if kind == Kind::Add {
        if before.is_some() {
            return Err(Failure::conflict(format!(
                "Add target already exists: {name}"
            )));
        }
        if expected_hash.is_some() {
            return Err(Failure::invalid("New file must not have expected_sha256"));
        }
    } else {
        let b = before.ok_or_else(|| {
            Failure::new(
                Code::NotFound,
                format!("Patch source not found: {name}"),
                "Read the source before preparing a patch.",
            )
        })?;
        changes::verify(
            expected_hash.ok_or_else(|| {
                let hint = if provided_hashes.is_empty() {
                    String::new()
                } else {
                    let keys: Vec<&str> = provided_hashes.keys().map(String::as_str).collect();
                    format!(" (provided keys: {keys:?})")
                };
                Failure::invalid(format!(
                    "Missing expected_sha256 for {name}{hint}; pass it in expected_sha256 or inline as `*** Update File: {name} @<8+hex>`"
                ))
            })?,
            b,
        )?;
    }
    Ok(())
}
