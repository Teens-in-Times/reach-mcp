//! Process-wide V8 platform initialization (modeled after OpenAI Codex `code-mode-runtime`).
use std::sync::OnceLock;

struct V8Platform {
    _platform: v8::SharedRef<v8::Platform>,
}

static V8_INIT: OnceLock<Result<V8Platform, String>> = OnceLock::new();

/// Initialize V8 once per process with ICU data and memory-conscious compiler flags.
pub(crate) fn ensure_initialized() -> Result<(), String> {
    match V8_INIT.get_or_init(init_once) {
        Ok(_) => Ok(()),
        Err(err) => Err(err.clone()),
    }
}

fn init_once() -> Result<V8Platform, String> {
    v8::icu::set_common_data_78(deno_core_icudata::ICU_DATA)
        .map_err(|code| format!("failed to initialize V8 ICU data: {code}"))?;
    v8::V8::set_flags_from_string("--no-maglev --no-turbolev --no-turbo-inline-array-builtins");
    let platform = v8::new_default_platform(1, false).make_shared();
    v8::V8::initialize_platform(platform.clone());
    v8::V8::initialize();
    Ok(V8Platform {
        _platform: platform,
    })
}
