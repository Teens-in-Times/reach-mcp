//! Deterministic, opt-in shell output compactor (`sh(..., { compact: "auto" })`).
//!
//! Strictly lossless in combination with `_out_N` spill: callers store the raw uncompacted
//! output first, then pass `text` here. Never mutates or drops fatal compiler/linker errors.

#[derive(Debug, Clone)]
pub struct CompactOutcome {
    pub text: String,
    pub bytes_saved: usize,
    pub compacted: bool,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutputProfile {
    Cargo,
    NodeTest,
    Pytest,
    Git,
    Generic,
}

/// Deterministically compacts verbose shell output when `compact == "auto"`.
pub fn compact_shell_output(
    command_hint: &str,
    text: &str,
    exit_code: Option<i32>,
) -> CompactOutcome {
    let orig_len = text.len();
    if orig_len < 512 {
        return CompactOutcome {
            text: text.to_owned(),
            bytes_saved: 0,
            compacted: false,
        };
    }

    let profile = detect_profile(command_hint, text);
    let candidate = match profile {
        OutputProfile::Cargo => compact_cargo(text, exit_code),
        OutputProfile::NodeTest => compact_node_test(text, exit_code),
        OutputProfile::Pytest => compact_pytest(text, exit_code),
        OutputProfile::Git => compact_git(text),
        OutputProfile::Generic => compact_generic(text),
    };

    if candidate.len() + 64 < orig_len {
        let saved = orig_len.saturating_sub(candidate.len());
        CompactOutcome {
            text: candidate,
            bytes_saved: saved,
            compacted: true,
        }
    } else {
        CompactOutcome {
            text: text.to_owned(),
            bytes_saved: 0,
            compacted: false,
        }
    }
}

fn detect_profile(command_hint: &str, text: &str) -> OutputProfile {
    let cmd = command_hint.to_ascii_lowercase();
    if cmd.contains("cargo ")
        || cmd.starts_with("cargo")
        || text.contains("   Compiling ")
        || text.contains("test result: ")
    {
        return OutputProfile::Cargo;
    }
    if cmd.contains("pytest") || text.contains("==== test session starts ====") {
        return OutputProfile::Pytest;
    }
    if cmd.contains("vitest")
        || cmd.contains("jest")
        || cmd.contains("npm test")
        || cmd.contains("node --test")
        || text.contains("TAP version ")
    {
        return OutputProfile::NodeTest;
    }
    if cmd.starts_with("git ") || cmd.contains(" git ") {
        return OutputProfile::Git;
    }
    OutputProfile::Generic
}

fn compact_cargo(text: &str, exit_code: Option<i32>) -> String {
    let mut kept = Vec::new();
    let mut compiled = 0usize;
    let mut passed_tests = 0usize;
    let mut seen_first_error = false;

    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.starts_with("Compiling ")
            || trimmed.starts_with("Checking ")
            || trimmed.starts_with("Downloading ")
            || trimmed.starts_with("Downloaded ")
            || trimmed.starts_with("Fresh ")
        {
            compiled += 1;
            continue;
        }
        if trimmed.starts_with("test ") && trimmed.ends_with("... ok") {
            passed_tests += 1;
            continue;
        }
        if trimmed.starts_with("error")
            || trimmed.starts_with("warning:")
            || trimmed.starts_with("FAILED")
            || trimmed.contains("panicked at")
        {
            seen_first_error = true;
        }
        if exit_code == Some(0)
            && trimmed.is_empty()
            && kept.last().is_some_and(|l: &String| l.is_empty())
        {
            continue;
        }
        kept.push(line.to_owned());
    }

    // Never silently drop linker/build-script errors when cargo failed without a standard error line.
    if exit_code != Some(0) && !seen_first_error && kept.is_empty() {
        return text.to_owned();
    }

    let mut out = Vec::new();
    if compiled > 0 {
        out.push(format!("[cargo: {compiled} build/check lines omitted]"));
    }
    if passed_tests > 0 {
        out.push(format!(
            "[cargo: {passed_tests} passing test lines omitted]"
        ));
    }
    out.extend(kept);
    out.join("\n")
}

fn compact_node_test(text: &str, exit_code: Option<i32>) -> String {
    let mut kept = Vec::new();
    let mut passed = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if (trimmed.starts_with("ok ") && !trimmed.contains("not ok"))
            || trimmed.starts_with("✔ ")
            || trimmed.starts_with("✓ ")
            || trimmed.starts_with("PASS ")
        {
            passed += 1;
            continue;
        }
        if exit_code == Some(0) && trimmed.starts_with("# Subtest:") {
            continue;
        }
        kept.push(line.to_owned());
    }
    if exit_code != Some(0) && kept.is_empty() {
        return text.to_owned();
    }
    let mut out = Vec::new();
    if passed > 0 {
        out.push(format!("[test: {passed} passing lines omitted]"));
    }
    out.extend(kept);
    out.join("\n")
}

fn compact_pytest(text: &str, exit_code: Option<i32>) -> String {
    let mut kept = Vec::new();
    let mut passed = 0usize;
    for line in text.lines() {
        let trimmed = line.trim_start();
        if trimmed.ends_with(" PASSED") || trimmed.contains(" PASSED [") {
            passed += 1;
            continue;
        }
        kept.push(line.to_owned());
    }
    if exit_code != Some(0) && kept.is_empty() {
        return text.to_owned();
    }
    let mut out = Vec::new();
    if passed > 0 {
        out.push(format!("[pytest: {passed} passing lines omitted]"));
    }
    out.extend(kept);
    out.join("\n")
}

fn compact_git(text: &str) -> String {
    compact_generic(text)
}

fn compact_generic(text: &str) -> String {
    let mut out: Vec<String> = Vec::new();
    let mut prev: Option<&str> = None;
    let mut repeat_count = 0usize;

    for line in text.lines() {
        if prev == Some(line) {
            repeat_count += 1;
            continue;
        }
        if repeat_count > 0 {
            out.push(format!("[... repeated {repeat_count} more times]"));
            repeat_count = 0;
        }
        out.push(line.to_owned());
        prev = Some(line);
    }
    if repeat_count > 0 {
        out.push(format!("[... repeated {repeat_count} more times]"));
    }
    out.join("\n")
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn compacts_cargo_build_and_passing_tests() {
        let mut raw = String::new();
        for i in 0..40 {
            raw.push_str(&format!("   Compiling crate_{i} v0.1.0\n"));
        }
        for i in 0..30 {
            raw.push_str(&format!("test mod::case_{i} ... ok\n"));
        }
        raw.push_str("test result: ok. 30 passed; 0 failed\n");

        let res = compact_shell_output("cargo test", &raw, Some(0));
        assert!(res.compacted);
        assert!(res.bytes_saved > 500);
        assert!(res.text.contains("40 build/check lines omitted"));
        assert!(res.text.contains("30 passing test lines omitted"));
        assert!(res.text.contains("test result: ok. 30 passed"));
    }

    #[test]
    fn never_drops_unrecognized_cargo_failure() {
        let mut raw = String::new();
        for i in 0..30 {
            raw.push_str(&format!("   Compiling crate_{i} v0.1.0\n"));
        }
        let res = compact_shell_output("cargo build", &raw, Some(101));
        assert!(!res.compacted);
        assert_eq!(res.text, raw);
    }
}
