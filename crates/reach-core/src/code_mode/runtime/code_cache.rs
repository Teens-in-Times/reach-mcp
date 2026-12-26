//! Process-wide V8 bytecode cache (`CodeCache`) for `HELPERS_JS`.
//!
//! Caches the compiled `HELPERS_JS` bytecode in a `OnceLock<Option<Box<[u8]>>>`
//! so subsequent V8 isolates skip re-parsing and re-compiling the bootstrap bundle.
//! Automatically bypassed when `REACH_V8_JITLESS` is enabled, and gracefully falls
//! back to normal `v8::Script::compile` whenever cached data is rejected or fails.
use std::sync::OnceLock;

const HELPERS_ORIGIN_NAME: &str = "reach_helpers.js";

static HELPERS_CODE_CACHE: OnceLock<Option<Box<[u8]>>> = OnceLock::new();

/// Diagnostic outcome of compiling `HELPERS_JS`.
#[cfg_attr(not(test), allow(dead_code))]
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct CompileOutcome {
    pub(crate) used_cache: bool,
    pub(crate) rejected: bool,
    pub(crate) jitless: bool,
}

fn parse_jitless_env(val: Option<&str>) -> bool {
    matches!(val, Some(v) if v == "1" || v.eq_ignore_ascii_case("true"))
}

fn is_jitless_env() -> bool {
    parse_jitless_env(std::env::var("REACH_V8_JITLESS").ok().as_deref())
}

fn make_helpers_origin<'s>(scope: &v8::PinScope<'s, '_>) -> Option<v8::ScriptOrigin<'s>> {
    let name = v8::String::new(scope, HELPERS_ORIGIN_NAME)?;
    Some(v8::ScriptOrigin::new(
        scope,
        name.into(),
        0,
        0,
        false,
        0,
        None,
        true,
        false,
        false,
        None,
    ))
}

/// Compile `HELPERS_JS` using the process-wide V8 `CodeCache` when available.
pub(super) fn compile_helpers_script<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
) -> Result<v8::Local<'s, v8::Script>, String> {
    let (script, _outcome) = compile_helpers_script_with_outcome(scope, source_text)?;
    Ok(script)
}

/// Compile `HELPERS_JS` and return diagnostic `CodeCache` status alongside the compiled script.
pub(crate) fn compile_helpers_script_with_outcome<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
) -> Result<(v8::Local<'s, v8::Script>, CompileOutcome), String> {
    compile_with_cache(scope, source_text, &HELPERS_CODE_CACHE, is_jitless_env())
}

#[cfg(test)]
pub(crate) fn compile_with_cache_for_test<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
    cache: &OnceLock<Option<Box<[u8]>>>,
    jitless: bool,
) -> Result<(v8::Local<'s, v8::Script>, CompileOutcome), String> {
    compile_with_cache(scope, source_text, cache, jitless)
}

fn compile_with_cache<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
    cache: &OnceLock<Option<Box<[u8]>>>,
    jitless: bool,
) -> Result<(v8::Local<'s, v8::Script>, CompileOutcome), String> {
    let src = v8::String::new(scope, source_text).ok_or("alloc helpers.js")?;
    let origin = make_helpers_origin(scope);

    if jitless {
        let script =
            v8::Script::compile(scope, src, origin.as_ref()).ok_or("compile helpers.js")?;
        return Ok((
            script,
            CompileOutcome {
                used_cache: false,
                rejected: false,
                jitless: true,
            },
        ));
    }

    if let Some(Some(bytes)) = cache.get() {
        let attempt = {
            let tc = std::pin::pin!(v8::TryCatch::new(scope));
            let tc = tc.init();
            let cached_data = v8::script_compiler::CachedData::new(bytes);
            let mut source = v8::script_compiler::Source::new_with_cached_data(
                src,
                origin.as_ref(),
                cached_data,
            );
            let compiled = v8::script_compiler::compile(
                &tc,
                &mut source,
                v8::script_compiler::CompileOptions::ConsumeCodeCache,
                v8::script_compiler::NoCacheReason::NoReason,
            );
            if let Some(script) = compiled {
                let rejected = source.get_cached_data().is_some_and(|d| d.rejected());
                Ok(Some((script, rejected)))
            } else if tc.has_terminated() || !tc.can_continue() {
                Err("compile helpers.js terminated".to_string())
            } else {
                Ok(None)
            }
        }?;
        if let Some((script, rejected)) = attempt {
            return Ok((
                script,
                CompileOutcome {
                    used_cache: true,
                    rejected,
                    jitless: false,
                },
            ));
        }
        let script =
            v8::Script::compile(scope, src, origin.as_ref()).ok_or("compile helpers.js")?;
        return Ok((
            script,
            CompileOutcome {
                used_cache: true,
                rejected: true,
                jitless: false,
            },
        ));
    }

    let script = v8::Script::compile(scope, src, origin.as_ref()).ok_or("compile helpers.js")?;
    let _ = cache.get_or_init(|| {
        script
            .get_unbound_script(scope)
            .create_code_cache()
            .map(|cd| Box::<[u8]>::from(&**cd))
    });
    Ok((
        script,
        CompileOutcome {
            used_cache: false,
            rejected: false,
            jitless: false,
        },
    ))
}
