use crate::error::Failure;
use crate::operation::OperationKind;

/// Enrich a serde `unknown field` decode failure with a deterministic `Did you mean '<nearest>'?`
/// suggestion (Levenshtein distance <= 2), falling back to `Expected fields: ...` when distance > 2, plus the full TypeScript signature.
pub fn enrich_decode_failure(op_name: &str, mut failure: Failure) -> Failure {
    if OperationKind::from_name(op_name) == Some(OperationKind::Info) {
        failure.recovery = "tools.info() takes no arguments (returns runtime/env metadata). To inspect a tool's TypeScript signature, call help(\"<name>\") in JS (e.g. help(\"write\")).".to_string();
        return failure;
    }
    let Some((bad, candidates)) = parse_unknown_field(&failure.message) else {
        return failure;
    };

    let bad_lower = bad.to_ascii_lowercase();
    if OperationKind::from_name(op_name) == Some(OperationKind::Write) && bad_lower == "overwrite" {
        failure.recovery = match lookup_full_ts_signature(op_name) {
            Some(sig) => format!(
                "tools.write uses OCC instead of `overwrite`: read the file first (auto-caches SHA-256) or pass `expected_sha256` from the conflict error. Signature: tools.{sig}"
            ),
            None => "tools.write uses OCC instead of `overwrite`: read the file first (auto-caches SHA-256) or pass `expected_sha256` from the conflict error.".to_string(),
        };
        return failure;
    }

    let best = candidates
        .iter()
        .copied()
        .map(|cand| (cand, levenshtein(&bad_lower, &cand.to_ascii_lowercase())))
        .filter(|&(_, dist)| dist <= 2)
        .min_by_key(|&(_, dist)| dist);

    if let Some((nearest, _)) = best {
        if let Some(sig) = lookup_full_ts_signature(op_name) {
            failure.recovery = format!("Did you mean '{nearest}'? Signature: tools.{sig}");
        } else {
            failure.recovery = format!("Did you mean '{nearest}'?");
        }
    } else if !candidates.is_empty() {
        let expected = candidates.join(", ");
        if let Some(sig) = lookup_full_ts_signature(op_name) {
            failure.recovery = format!("Expected fields: {expected}. Signature: tools.{sig}");
        } else {
            failure.recovery = format!("Expected fields: {expected}.");
        }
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

fn lookup_full_ts_signature(op_name: &str) -> Option<String> {
    crate::catalog::spec_by_name(op_name).map(|spec| spec.full_ts_signature.clone())
}
