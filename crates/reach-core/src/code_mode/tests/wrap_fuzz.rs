//! Deterministic fuzz tests for JavaScript cell wrapping and SyntaxError line mapping.
use crate::code_mode::{
    common::{
        format_syntax_error_with_location, wrap_cell_expression_fn, wrap_cell_statement_fn,
        wrap_cell_tail_return_fn,
    },
    v8_init::ensure_initialized,
};

const FUZZ_BASE_SEED: u64 = 0x5245_4143_485f_5634; // "REACH_V4"
const VALID_CASE_COUNT: usize = 2_000;
const SYNTAX_ERR_CASE_COUNT: usize = 300;

struct XorShift64(u64);

impl XorShift64 {
    fn new(seed: u64) -> Self {
        Self(if seed == 0 {
            0x9e37_79b9_7f4a_7c15
        } else {
            seed
        })
    }

    fn next_u64(&mut self) -> u64 {
        let mut x = self.0;
        x ^= x << 13;
        x ^= x >> 7;
        x ^= x << 17;
        self.0 = x;
        x
    }

    fn gen_usize(&mut self, upper: usize) -> usize {
        (self.next_u64() as usize) % upper
    }

    fn gen_bool(&mut self, num: usize, den: usize) -> bool {
        self.gen_usize(den) < num
    }

    fn pick<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        &slice[self.gen_usize(slice.len())]
    }
}

fn make_cell_origin<'s>(scope: &v8::PinScope<'s, '_>) -> Result<v8::ScriptOrigin<'s>, String> {
    let name = v8::String::new(scope, "exec_main.mjs").ok_or("alloc origin")?;
    Ok(v8::ScriptOrigin::new(
        scope,
        name.into(),
        0,
        0,
        true,
        0,
        None,
        true,
        false,
        false,
        None,
    ))
}

macro_rules! format_tc_error {
    ($tc:expr) => {{
        let tc = &mut $tc;
        if tc.has_terminated() || !tc.can_continue() {
            "execution terminated".to_string()
        } else {
            tc.exception()
                .and_then(|exc| exc.to_string(tc))
                .map(|s| s.to_rust_string_lossy(tc))
                .unwrap_or_else(|| "unknown JavaScript exception".to_string())
        }
    }};
}

fn compile_with_pipeline<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
) -> Result<(v8::Local<'s, v8::Script>, &'static str), String> {
    let candidates = [
        ("expr", wrap_cell_expression_fn(source_text)),
        ("tail", wrap_cell_tail_return_fn(source_text)),
    ];
    for (mode, wrapped) in candidates {
        let Some(candidate) = wrapped else {
            continue;
        };
        let tc = std::pin::pin!(v8::TryCatch::new(scope));
        let tc = tc.init();
        if let Some(src) = v8::String::new(&tc, &format!("{candidate}()")) {
            let origin = make_cell_origin(&tc)?;
            if let Some(script) = v8::Script::compile(&tc, src, Some(&origin)) {
                return Ok((script, mode));
            }
        }
        if tc.has_terminated() || !tc.can_continue() {
            return Err("execution terminated".to_string());
        }
    }
    compile_statement_with_location(scope, source_text).map(|script| (script, "stmt"))
}

fn compile_statement_with_location<'s>(
    scope: &mut v8::PinScope<'s, '_>,
    source_text: &str,
) -> Result<v8::Local<'s, v8::Script>, String> {
    let tc = std::pin::pin!(v8::TryCatch::new(scope));
    let mut tc = tc.init();
    let wrapped = format!("{}()", wrap_cell_statement_fn(source_text));
    let src = v8::String::new(&tc, &wrapped).ok_or("failed to allocate script source")?;
    let origin = make_cell_origin(&tc)?;
    v8::Script::compile(&tc, src, Some(&origin)).ok_or_else(|| {
        let loc = tc.message().and_then(|msg| {
            let line = msg.get_line_number(&tc)?;
            let col = Some(msg.get_start_column().saturating_add(1));
            Some((line, col))
        });
        let base = format_tc_error!(tc);
        if base.contains("SyntaxError")
            && let Some((line, col)) = loc
        {
            format_syntax_error_with_location(&base, source_text, line, col)
        } else {
            base
        }
    })
}

fn gen_comment(rng: &mut XorShift64) -> &'static str {
    const COMMENTS: &[&str] = &[
        "",
        " // trailing line comment",
        " /* inline comment */",
        " /* multi\nline comment */",
    ];
    rng.pick(COMMENTS)
}

fn gen_prefix_stmt(rng: &mut XorShift64, id: usize) -> String {
    let body = match rng.gen_usize(18) {
        // Regex literals vs division chains
        0 => format!(r#"const r{id} = /a\/b[/]c/gi.test("a/b/c");"#),
        1 => format!(
            "let a{id} = 10, b{id} = 2, c{id} = 3, d{id} = 2; const div{id} = (a{id} + b{id}) / c{id} / d{id};"
        ),
        2 => format!(r#"const rq{id} = "a\"b".replace(/"/g, "");"#),
        3 => format!(r#"const rc{id} = /\/\*foo/.test("/*foo");"#),
        // Deeply nested template literals
        4 => format!(
            "const tx{id} = 8; const t{id} = `pre ${{ {{ k: `inner ${{tx{id} / 2}}` }}.k }} post`;"
        ),
        5 => format!("const t{id} = `outer ${{`${{`deep ${{1 + 2}}`}} // not comment;`}} end`;"),
        // ASI newlines after ), ], }, identifiers, numbers, strings, ++/--
        6 => format!("const fn{id} = () => 3\nconst fv{id} = fn{id}();"),
        7 => format!("const arr{id} = [1, 2, 3]\nconst al{id} = arr{id}.length;"),
        8 => format!("const obj{id} = {{ a: 1, b: 2 }}\nconst oa{id} = obj{id}.a;"),
        9 => format!("let n{id} = 1\nconst m{id} = n{id} + 1\nconst s{id} = \"ok\"\nvoid s{id};"),
        10 => format!("let inc{id} = 2\ninc{id}++\ninc{id}--;"),
        11 => format!("let pre{id} = 4\n++pre{id}\n--pre{id};"),
        // Control statements
        12 => format!("if (true) {{ let tmp = {id}; tmp += 1; }} else {{ void 0; }}"),
        13 => "for (let i = 0; i < 2; i++) { void i; }".to_string(),
        14 => format!(
            "let dw{id} = 0; do {{ dw{id}++; }} while (dw{id} < 1); try {{ void dw{id}; }} catch (e) {{ void e; }} finally {{ void 0; }}"
        ),
        15 => format!(
            "switch ({}) {{ case 0: break; default: break; }} lbl{id}: for (let j = 0; j < 2; j++) {{ if (j === 1) break lbl{id}; }}",
            id % 2
        ),
        // Arrow functions
        16 => format!(
            "const af{id} = x => x + 1; const aaf{id} = async (a) => {{ return a; }}; void af{id}; void aaf{id};"
        ),
        // Unicode identifiers
        _ => format!(
            "const 变量{id} = 1; const αβ{id} = 2; const café{id} = \"ok\"; void (变量{id} + αβ{id}); void café{id};"
        ),
    };
    let comment = gen_comment(rng);
    format!("{body}{comment}")
}

fn gen_tail(rng: &mut XorShift64, id: usize) -> (String, Option<&'static str>) {
    if rng.gen_bool(3, 4) {
        let (expr, expected) = match rng.gen_usize(10) {
            0 => ("((6 + 4) / 2 / 5)", "1"),
            1 => (r#"/a\/b[/]c/gi.test("a/b/c")"#, "true"),
            2 => (
                "`pre ${ { k: `inner ${8 / 2}` }.k } post`",
                "pre inner 4 post",
            ),
            3 => ("({ ok: 1 })", "[object Object]"),
            4 => ("[1, 2, 3]", "1,2,3"),
            5 => ("(() => { const 变量 = 99; return 变量; })()", "99"),
            6 => ("((x) => x + 1)(41)", "42"),
            7 => ("({ default: 10 }).default / 2", "5"),
            8 => ("(() => { let n = 8; return n++ / 2; })()", "4"),
            _ => (
                "(() => { const αβ = 3; const café = 4; return αβ + café; })()",
                "7",
            ),
        };
        let semi = if rng.gen_bool(1, 2) { ";" } else { "" };
        let comment = gen_comment(rng);
        (format!("{expr}{semi}{comment}"), Some(expected))
    } else {
        let stmt = match rng.gen_usize(5) {
            0 => "if (true) { void 1; }".to_string(),
            1 => "for (let i = 0; i < 1; i++) { void i; }".to_string(),
            2 => "try { void 0; } catch (_) {}".to_string(),
            3 => format!("const done{id} = 1;"),
            _ => "do { void 0; } while (false);".to_string(),
        };
        let comment = gen_comment(rng);
        (format!("{stmt}{comment}"), None)
    }
}

fn gen_valid_program(rng: &mut XorShift64) -> (String, Option<&'static str>) {
    let stmt_count = 2 + rng.gen_usize(5);
    let mut parts = Vec::with_capacity(stmt_count + 1);
    for idx in 0..stmt_count {
        parts.push(gen_prefix_stmt(rng, idx));
    }
    let (tail, expected) = gen_tail(rng, stmt_count);
    parts.push(tail);
    let sep = if rng.gen_bool(3, 4) { "\n" } else { "\n\n" };
    (parts.join(sep), expected)
}

#[test]
fn wrap_fuzz_2000_valid_multistmt_programs() {
    ensure_initialized().expect("initialize V8");
    let mut isolate = v8::Isolate::new(v8::CreateParams::default());
    v8::scope!(let scope, &mut isolate);
    let context = v8::Context::new(scope, Default::default());
    let scope = &mut v8::ContextScope::new(scope, context);

    let mut master_rng = XorShift64::new(FUZZ_BASE_SEED);
    for iter in 0..VALID_CASE_COUNT {
        let case_seed = master_rng.next_u64();
        let mut rng = XorShift64::new(case_seed);
        let (source, expected) = gen_valid_program(&mut rng);

        let (script, mode) = compile_with_pipeline(scope, &source).unwrap_or_else(|err| {
            panic!(
                "compile failed (iter={iter}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x}):\n{err}\n--- source ---\n{source}"
            )
        });

        if let Some(expected_str) = expected {
            assert_ne!(
                mode, "stmt",
                "expected value-expression tail to wrap via expr/tail (iter={iter}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x}):\n--- source ---\n{source}"
            );
            let tc = std::pin::pin!(v8::TryCatch::new(scope));
            let mut tc = tc.init();
            let result = script.run(&tc).unwrap_or_else(|| {
                let err = format_tc_error!(tc);
                panic!(
                    "run failed (iter={iter}, mode={mode}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x}): {err}\n--- source ---\n{source}"
                )
            });
            tc.perform_microtask_checkpoint();
            assert!(
                !tc.has_caught(),
                "uncaught exception (iter={iter}, mode={mode}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x}): {}\n--- source ---\n{source}",
                format_tc_error!(tc)
            );
            let promise = v8::Local::<v8::Promise>::try_from(result).unwrap_or_else(|_| {
                panic!(
                    "expected Promise result (iter={iter}, mode={mode}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x})"
                )
            });
            assert_eq!(
                promise.state(),
                v8::PromiseState::Fulfilled,
                "expected Fulfilled promise (iter={iter}, mode={mode}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x}): state={:?}\n--- source ---\n{source}",
                promise.state()
            );
            let val = promise.result(&tc);
            assert!(
                !val.is_undefined(),
                "expected non-undefined tail value (iter={iter}, mode={mode}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x})\n--- source ---\n{source}"
            );
            let actual = val.to_rust_string_lossy(&tc);
            assert_eq!(
                actual, expected_str,
                "unexpected tail value (iter={iter}, mode={mode}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x})\n--- source ---\n{source}"
            );
        }
    }
}

#[test]
fn wrap_fuzz_300_syntax_error_line_drift() {
    ensure_initialized().expect("initialize V8");
    let mut isolate = v8::Isolate::new(v8::CreateParams::default());
    v8::scope!(let scope, &mut isolate);
    let context = v8::Context::new(scope, Default::default());
    let scope = &mut v8::ContextScope::new(scope, context);

    const BAD_LINES: &[&str] = &[
        "const = 1;",
        "let x = ;",
        "const bad = (1 + 2;",
        "const obj = { a: , b: 2 };",
        "function () {}",
        "const arr = [1, 2, ;",
        "return * 3;",
        "const q = 1 +++ 2;",
    ];

    let mut master_rng = XorShift64::new(FUZZ_BASE_SEED ^ 0xa5a5_5a5a_f0f0_0f0f);
    for iter in 0..SYNTAX_ERR_CASE_COUNT {
        let case_seed = master_rng.next_u64();
        let mut rng = XorShift64::new(case_seed);
        let total_lines = 3 + rng.gen_usize(23);
        let target_line = 1 + rng.gen_usize(total_lines);
        let bad = *rng.pick(BAD_LINES);

        let mut lines = Vec::with_capacity(total_lines);
        for ln in 1..=total_lines {
            if ln == target_line {
                lines.push(bad.to_string());
            } else {
                let valid = match rng.gen_usize(7) {
                    0 => format!("const v{ln} = {ln};"),
                    1 => format!("let s{ln} = \"ok\";"),
                    2 => format!("// comment line {ln}"),
                    3 => format!("const r{ln} = /a\\/b/gi;"),
                    4 => format!("const t{ln} = `line {ln}`;"),
                    5 => format!("const 变量{ln} = {ln};"),
                    _ => format!("if (true) {{ void {ln}; }}"),
                };
                lines.push(valid);
            }
        }
        let source = lines.join("\n");
        let Err(err) = compile_statement_with_location(scope, &source) else {
            panic!(
                "expected SyntaxError (iter={iter}, target_line={target_line}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x}):\n--- source ---\n{source}"
            );
        };
        assert!(
            err.contains("SyntaxError"),
            "expected SyntaxError text (iter={iter}, target_line={target_line}, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x}):\n{err}"
        );
        let needle = format!("at line {target_line}:");
        assert!(
            err.contains(&needle),
            "line-number drift detected (iter={iter}, expected `{needle}`, base_seed={FUZZ_BASE_SEED:#x}, case_seed={case_seed:#x}):\n{err}\n--- source ---\n{source}"
        );
    }
}
