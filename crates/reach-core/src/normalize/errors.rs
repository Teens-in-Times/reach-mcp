use crate::{
    error::Failure,
    operation::{
        OperationKind,
        dialect::{DialectKind, OuterToolKind},
    },
};

/// Enrich a serde `unknown field` decode failure with a deterministic dialect-projected
/// `Did you mean '<native>'?` suggestion (Levenshtein distance <= 2), falling back to
/// `Expected fields: ...` when distance > 2, plus the projected TypeScript signature.
pub fn enrich_decode_failure_for_dialect(
    op_name: &str,
    dialect: DialectKind,
    mut failure: Failure,
) -> Failure {
    let kind = OperationKind::from_name(op_name);
    if kind == Some(OperationKind::Info) {
        failure.recovery = "tools.info() takes no arguments (returns runtime/env metadata). To inspect a tool's TypeScript signature, call help(\"<name>\") in JS (e.g. help(\"write\")).".to_string();
        return failure;
    }
    if kind == Some(OperationKind::Read)
        && failure.message.contains("limit:")
        && failure.message.contains("got 0")
    {
        failure.recovery = if dialect.overlay().has_read_line_range() {
            "Omit `end_line` for the default read window (<=400 lines auto-full), pass `end_line >= start_line` (>= 1), or pass `metadata_only: true` for file stats without text.".to_string()
        } else {
            "Omit `limit` for the default read window (<=400 lines auto-full), pass a positive integer (1..=2000), or pass `metadata_only: true` for file stats without text.".to_string()
        };
        return failure;
    }
    let Some((bad, raw_candidates)) = parse_unknown_field(&failure.message) else {
        return failure;
    };

    if kind == Some(OperationKind::Read) && bad.eq_ignore_ascii_case("allow_large") {
        let range_hint = if dialect.overlay().has_read_line_range() {
            "`start_line`/`end_line`"
        } else {
            "`offset`/`limit`"
        };
        let hint = format!(
            "tools.read has no `allow_large` flag: pass `raw: true` for large verbatim text reads (up to 512 KiB without line truncation), {range_hint} for paged ranges, or `binary: true` with `byte_offset`/`max_bytes` for chunked reads."
        );
        if let Some(sig) = lookup_full_ts_signature(op_name, dialect) {
            failure.recovery = format!("{hint} Signature: tools.{sig}");
        } else {
            failure.recovery = hint;
        }
        return failure;
    }

    let overlay = dialect.overlay();
    let mut projected: Vec<&str> = Vec::with_capacity(raw_candidates.len());
    for cand in raw_candidates {
        let mapped = kind
            .and_then(|k| overlay.inner_native_for(k, cand))
            .unwrap_or(cand);
        if !projected.contains(&mapped) {
            projected.push(mapped);
        }
    }

    let bad_lower = bad.to_ascii_lowercase();
    let best = projected
        .iter()
        .copied()
        .map(|cand| (cand, levenshtein(&bad_lower, &cand.to_ascii_lowercase())))
        .filter(|&(_, dist)| dist <= 2)
        .min_by_key(|&(_, dist)| dist);

    if let Some((nearest, _)) = best {
        if let Some(sig) = lookup_full_ts_signature(op_name, dialect) {
            failure.recovery = format!("Did you mean '{nearest}'? Signature: tools.{sig}");
        } else {
            failure.recovery = format!("Did you mean '{nearest}'?");
        }
    } else if !projected.is_empty() {
        let expected = projected.join(", ");
        if let Some(sig) = lookup_full_ts_signature(op_name, dialect) {
            failure.recovery = format!("Expected fields: {expected}. Signature: tools.{sig}");
        } else {
            failure.recovery = format!("Expected fields: {expected}.");
        }
    }

    failure
}

/// Enrich an outer MCP tool (`Explore`/`Exec`/`Wait`/`Cancel`) decode failure with
/// dialect-projected expected field names, `Did you mean '<native>'?` recovery, and signature.
pub fn enrich_outer_decode_failure_for_dialect(
    tool_name: &str,
    dialect: DialectKind,
    mut failure: Failure,
) -> Failure {
    let sig = crate::catalog::signature_for_dialect(tool_name, dialect);
    let (nearest, rewrite_clause) = {
        let Some((bad, raw_candidates)) = parse_unknown_field(&failure.message) else {
            if let Some(sig) = sig {
                failure.recovery = format!("Signature: {sig}");
            }
            return failure;
        };

        let outer = OuterToolKind::from_name(tool_name);
        let overlay = dialect.overlay();
        let mut projected: Vec<&str> = Vec::with_capacity(raw_candidates.len());
        let mut any_changed = false;
        for cand in &raw_candidates {
            let mapped = outer
                .and_then(|k| overlay.outer_native_for(k, cand))
                .unwrap_or(cand);
            if mapped != *cand {
                any_changed = true;
            }
            if !projected.contains(&mapped) {
                projected.push(mapped);
            }
        }

        let bad_lower = bad.to_ascii_lowercase();
        let nearest = projected
            .iter()
            .copied()
            .map(|cand| (cand, levenshtein(&bad_lower, &cand.to_ascii_lowercase())))
            .filter(|&(_, dist)| dist <= 2)
            .min_by_key(|&(_, dist)| dist)
            .map(|(cand, _)| cand.to_owned());

        let rewrite_clause = if any_changed {
            let quoted: Vec<String> = projected.iter().map(|f| format!("`{f}`")).collect();
            Some(match quoted.as_slice() {
                [] => String::new(),
                [only] => format!(", expected {only}"),
                _ => format!(", expected one of {}", quoted.join(", ")),
            })
        } else {
            None
        };
        (nearest, rewrite_clause)
    };

    if let Some(expected_clause) = rewrite_clause
        && let Some(exp_idx) = failure.message.find(", expected ")
    {
        failure.message.truncate(exp_idx);
        failure.message.push_str(&expected_clause);
    }

    if let Some(nearest) = nearest {
        if let Some(sig) = sig {
            failure.recovery = format!("Did you mean '{nearest}'? Signature: {sig}");
        } else {
            failure.recovery = format!("Did you mean '{nearest}'?");
        }
    } else if let Some(sig) = sig {
        failure.recovery = format!("Signature: {sig}");
    }

    failure
}

fn parse_unknown_field(msg: &str) -> Option<(&str, Vec<&str>)> {
    const MARKER: &str = "unknown field `";
    let start = msg.find(MARKER)? + MARKER.len();
    let rest = &msg[start..];
    let end = rest.find('`')?;
    let bad = &rest[..end];
    let after = &rest[end + 1..];

    let mut candidates = Vec::new();
    let mut cursor = after;
    while let Some(open) = cursor.find('`') {
        let inner = &cursor[open + 1..];
        let Some(close) = inner.find('`') else {
            break;
        };
        candidates.push(&inner[..close]);
        cursor = &inner[close + 1..];
    }

    Some((bad, candidates))
}

fn levenshtein(a: &str, b: &str) -> usize {
    let a: Vec<char> = a.chars().collect();
    let b: Vec<char> = b.chars().collect();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut curr = vec![0; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        curr[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            curr[j + 1] = (prev[j + 1] + 1).min(curr[j] + 1).min(prev[j] + cost);
        }
        std::mem::swap(&mut prev, &mut curr);
    }
    prev[b.len()]
}

fn lookup_full_ts_signature(op_name: &str, dialect: DialectKind) -> Option<String> {
    crate::catalog::spec_by_name_for_dialect(op_name, dialect)
        .map(|spec| spec.full_ts_signature.clone())
}
