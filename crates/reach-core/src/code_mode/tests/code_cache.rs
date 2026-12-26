use super::super::*;
use std::sync::OnceLock;

fn with_fresh_isolate<T>(f: impl FnOnce(&mut v8::PinScope<'_, '_>) -> T) -> T {
    v8_init::ensure_initialized().expect("V8 init");
    let mut isolate = v8::Isolate::new(v8::CreateParams::default());
    v8::scope!(let scope, &mut isolate);
    let context = v8::Context::new(scope, Default::default());
    let scope = &mut v8::ContextScope::new(scope, context);
    f(scope)
}

fn eval_bool(scope: &mut v8::PinScope<'_, '_>, code: &str) -> bool {
    let src = v8::String::new(scope, code).expect("alloc eval source");
    let script = v8::Script::compile(scope, src, None).expect("compile eval");
    let val = script.run(scope).expect("run eval");
    val.boolean_value(scope)
}

#[test]
fn helpers_code_cache_hits_warm_across_fresh_isolates() {
    let cache: OnceLock<Option<Box<[u8]>>> = OnceLock::new();
    let jitless_env = std::env::var("REACH_V8_JITLESS")
        .ok()
        .is_some_and(|v| v == "1" || v.eq_ignore_ascii_case("true"));

    let first = with_fresh_isolate(|scope| {
        let (_script, outcome) = runtime::code_cache::compile_with_cache_for_test(
            scope,
            js::HELPERS_JS,
            &cache,
            jitless_env,
        )
        .expect("cold compile helpers.js");
        outcome
    });
    assert!(!first.used_cache);
    assert!(!first.rejected);
    assert_eq!(first.jitless, jitless_env);

    let second = with_fresh_isolate(|scope| {
        let (_script, outcome) = runtime::code_cache::compile_with_cache_for_test(
            scope,
            js::HELPERS_JS,
            &cache,
            jitless_env,
        )
        .expect("warm compile helpers.js");
        outcome
    });
    if jitless_env {
        assert!(!second.used_cache);
        assert!(second.jitless);
    } else {
        assert!(
            cache.get().and_then(|o| o.as_ref()).is_some(),
            "expected V8 to produce cached bytecode for HELPERS_JS"
        );
        assert!(second.used_cache, "second isolate should consume CodeCache");
        assert!(
            !second.rejected,
            "warm CodeCache hit must not be rejected in default mode"
        );
        assert!(!second.jitless);
    }
}

#[test]
fn helpers_code_cache_jitless_and_corrupt_cache_fallback_gracefully() {
    let jitless_cache: OnceLock<Option<Box<[u8]>>> = OnceLock::new();
    let outcome = with_fresh_isolate(|scope| {
        let (script, outcome) = runtime::code_cache::compile_with_cache_for_test(
            scope,
            js::HELPERS_JS,
            &jitless_cache,
            true,
        )
        .expect("jitless compile helpers.js");
        let ret = script.run(scope).expect("run jitless helpers.js");
        assert!(ret.is_object(), "helpers.js must return hooks object");
        outcome
    });
    assert!(!outcome.used_cache);
    assert!(!outcome.rejected);
    assert!(outcome.jitless);
    assert!(
        jitless_cache.get().is_none(),
        "jitless mode must not populate CodeCache"
    );

    let corrupt_cache: OnceLock<Option<Box<[u8]>>> = OnceLock::new();
    let _ = corrupt_cache.set(Some(vec![0xDE, 0xAD, 0xBE, 0xEF].into_boxed_slice()));
    let fallback = with_fresh_isolate(|scope| {
        let (script, outcome) = runtime::code_cache::compile_with_cache_for_test(
            scope,
            js::HELPERS_JS,
            &corrupt_cache,
            false,
        )
        .expect("corrupt cache fallback compile");
        let ret = script.run(scope).expect("run fallback helpers.js");
        assert!(
            ret.is_object(),
            "fallback helpers.js must return hooks object"
        );
        outcome
    });
    assert!(fallback.used_cache);
    assert!(fallback.rejected, "corrupt cache data must be rejected");
    assert!(!fallback.jitless);
}

#[test]
fn helpers_code_cache_preserves_hooks_and_sandbox_invariants_across_isolates() {
    let run_check = || {
        with_fresh_isolate(|scope| {
            let (script, _outcome) =
                runtime::code_cache::compile_helpers_script_with_outcome(scope, js::HELPERS_JS)
                    .expect("compile helpers.js");
            let ret = script.run(scope).expect("run helpers.js");
            let hooks = v8::Local::<v8::Object>::try_from(ret).expect("hooks object");
            for name in ["installInputs", "wrapTools", "emitReturnValue"] {
                let key = v8::String::new(scope, name).expect("alloc hook name");
                let val = hooks.get(scope, key.into()).expect("get hook");
                assert!(val.is_function(), "hook `{name}` must be a function");
            }
            assert!(
                eval_bool(
                    scope,
                    "typeof Buffer === 'object' && typeof Buffer.from === 'function' && Object.isFrozen(Buffer)"
                ),
                "Buffer stdlib should be installed"
            );
            assert!(
                eval_bool(
                    scope,
                    "typeof URL === 'function' && typeof TextEncoder === 'function'"
                ),
                "URL and TextEncoder stdlib should be installed"
            );
        });
    };

    run_check();
    run_check();
}
