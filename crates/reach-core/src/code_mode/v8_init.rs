//! Process-wide V8 platform initialization and optional `--jitless` mode.
// Adapted in part from openai/codex (codex-rs/code-mode-runtime/src/v8_init.rs),
// Copyright 2025 OpenAI, licensed under Apache-2.0; modified for Reach.
use std::sync::OnceLock;

/// Process-wide V8 JIT execution mode (set once before `v8::V8::initialize()`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum V8JitMode {
    Enabled,
    Disabled,
}

impl V8JitMode {
    fn parse_env(val: Option<&str>) -> Self {
        match val {
            Some(v) if v == "1" || v.eq_ignore_ascii_case("true") => Self::Disabled,
            _ => Self::Enabled,
        }
    }

    fn from_env() -> Self {
        Self::parse_env(std::env::var("REACH_V8_JITLESS").ok().as_deref())
    }
}

struct V8Platform {
    _platform: v8::SharedRef<v8::Platform>,
    _jit_mode: V8JitMode,
}

static V8_INIT: OnceLock<Result<V8Platform, String>> = OnceLock::new();

/// Initialize V8 once per process with ICU data and memory-conscious compiler flags.
/// Set `REACH_V8_JITLESS=1` to force `--jitless` mode (e.g. for hardened/W^X environments).
pub(crate) fn ensure_initialized() -> Result<(), String> {
    match V8_INIT.get_or_init(init_once) {
        Ok(_) => Ok(()),
        Err(err) => Err(err.clone()),
    }
}

/// Returns whether V8 was configured with `--jitless` mode.
pub(crate) fn is_jitless() -> bool {
    match V8_INIT.get() {
        Some(Ok(platform)) => platform._jit_mode == V8JitMode::Disabled,
        _ => V8JitMode::from_env() == V8JitMode::Disabled,
    }
}

fn init_once() -> Result<V8Platform, String> {
    v8::icu::set_common_data_78(deno_core_icudata::ICU_DATA)
        .map_err(|code| format!("failed to initialize V8 ICU data: {code}"))?;
    let jit_mode = V8JitMode::from_env();
    let flags = match jit_mode {
        V8JitMode::Enabled => "--no-maglev --no-turbolev --no-turbo-inline-array-builtins",
        V8JitMode::Disabled => {
            "--no-maglev --no-turbolev --no-turbo-inline-array-builtins --jitless"
        }
    };
    v8::V8::set_flags_from_string(flags);
    let platform = v8::new_default_platform(1, false).make_shared();
    v8::V8::initialize_platform(platform.clone());
    v8::V8::initialize();
    Ok(V8Platform {
        _platform: platform,
        _jit_mode: jit_mode,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn v8_init_is_idempotent_and_parses_jitless_env() {
        assert_eq!(V8JitMode::parse_env(None), V8JitMode::Enabled);
        assert_eq!(V8JitMode::parse_env(Some("0")), V8JitMode::Enabled);
        assert_eq!(V8JitMode::parse_env(Some("1")), V8JitMode::Disabled);
        assert_eq!(V8JitMode::parse_env(Some("TRUE")), V8JitMode::Disabled);
        ensure_initialized().expect("first V8 init");
        ensure_initialized().expect("idempotent V8 init");
    }

    #[test]
    fn v8_sandbox_symbol_is_linked_and_queried() {
        unsafe extern "C" {
            fn v8__V8__IsSandboxEnabled() -> bool;
        }
        let sandboxed = unsafe { v8__V8__IsSandboxEnabled() };
        let _ = sandboxed;
    }
}
