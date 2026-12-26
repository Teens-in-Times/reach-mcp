use super::wrap_cell_tail_return_fn;

#[test]
fn tail_return_after_block_statements() {
    let src = "try {} catch (e) {}\n({ a: 1 })";
    let wrapped = wrap_cell_tail_return_fn(src).expect("should wrap tail after catch block");
    assert_eq!(
        wrapped,
        "(async () => {\n\"use strict\";\ntry {} catch (e) {}\nreturn (({ a: 1 })\n);\n})"
    );

    let src_if = "if (x) { a() }\n({ b: 2 })";
    let wrapped_if = wrap_cell_tail_return_fn(src_if).expect("should wrap tail after if block");
    assert_eq!(
        wrapped_if,
        "(async () => {\n\"use strict\";\nif (x) { a() }\nreturn (({ b: 2 })\n);\n})"
    );

    let src_arr = "if (x) { f() }\n[1, 2]";
    let wrapped_arr = wrap_cell_tail_return_fn(src_arr).expect("should wrap array after if block");
    assert_eq!(
        wrapped_arr,
        "(async () => {\n\"use strict\";\nif (x) { f() }\nreturn ([1, 2]\n);\n})"
    );
}

#[test]
fn object_literal_and_arrow_return_preserved() {
    // Object literal followed by newline + `(` is still a continuation, not a block end.
    assert_eq!(wrap_cell_tail_return_fn("const o = { a: 1 }\n(f)()"), None);
    assert!(wrap_cell_tail_return_fn("const x = 1;\nasync () => ({ x })").is_some());
}

#[test]
fn regex_literal_after_stmt_header_paren() {
    let src = "if (true) /';/.test(\"a\")\n42";
    let wrapped = wrap_cell_tail_return_fn(src).expect("should wrap 42 after regex in if");
    assert_eq!(
        wrapped,
        "(async () => {\n\"use strict\";\nif (true) /';/.test(\"a\")\nreturn (42\n);\n})"
    );
}

#[test]
fn prefix_inc_dec_after_newline_starts_statement() {
    let src = "let a = 1\n++a";
    let wrapped = wrap_cell_tail_return_fn(src).expect("should wrap ++a after newline");
    assert_eq!(
        wrapped,
        "(async () => {\n\"use strict\";\nlet a = 1\nreturn (++a\n);\n})"
    );

    let src_dec = "let b = 2\n--b";
    let wrapped_dec = wrap_cell_tail_return_fn(src_dec).expect("should wrap --b after newline");
    assert_eq!(
        wrapped_dec,
        "(async () => {\n\"use strict\";\nlet b = 2\nreturn (--b\n);\n})"
    );
}

#[test]
fn tail_return_preserves_line_numbers() {
    let src = "const a = 1;\nconst b = null;\nb.prop";
    let wrapped = wrap_cell_tail_return_fn(src).expect("should wrap b.prop");
    assert_eq!(
        wrapped,
        "(async () => {\n\"use strict\";\nconst a = 1;\nconst b = null;\nreturn (b.prop\n);\n})"
    );
    let tail_line = wrapped.lines().position(|l| l.contains("b.prop")).unwrap() + 1;
    let prev_line = wrapped.lines().position(|l| l.contains("const b")).unwrap() + 1;
    assert_eq!(tail_line, prev_line + 1);
}

#[test]
fn tail_return_after_do_while() {
    let src_obj = "do { x++ } while (false)\n({ a: 1 })";
    let wrapped_obj =
        wrap_cell_tail_return_fn(src_obj).expect("should wrap ({ a: 1 }) after do-while");
    assert_eq!(
        wrapped_obj,
        "(async () => {\n\"use strict\";\ndo { x++ } while (false)\nreturn (({ a: 1 })\n);\n})"
    );

    let src_num = "do { x++ } while (false)\n42";
    let wrapped_num = wrap_cell_tail_return_fn(src_num).expect("should wrap 42 after do-while");
    assert_eq!(
        wrapped_num,
        "(async () => {\n\"use strict\";\ndo { x++ } while (false)\nreturn (42\n);\n})"
    );
}

#[test]
fn tail_return_after_labeled_block() {
    let src = "label: { break label; }\n({ a: 1 })";
    let wrapped =
        wrap_cell_tail_return_fn(src).expect("should wrap ({ a: 1 }) after labeled block");
    assert_eq!(
        wrapped,
        "(async () => {\n\"use strict\";\nlabel: { break label; }\nreturn (({ a: 1 })\n);\n})"
    );
}

#[test]
fn tail_return_after_function_and_class_decls() {
    for (decl, label) in [
        ("function f() {}", "function"),
        ("async function f() {}", "async function"),
        ("class C {}", "class"),
    ] {
        let src = format!("{decl}\n({{ a: 1 }})");
        let wrapped = wrap_cell_tail_return_fn(&src).expect("should wrap tail after declaration");
        assert_eq!(
            wrapped,
            format!("(async () => {{\n\"use strict\";\n{decl}\nreturn (({{ a: 1 }})\n);\n}})"),
            "failed for {label}"
        );
    }
}

#[test]
fn regex_literal_after_block_closing_brace() {
    let src = "if (x) { a() } /';/.test(\"a\")\n42";
    let wrapped =
        wrap_cell_tail_return_fn(src).expect("should wrap 42 after regex following block");
    assert_eq!(
        wrapped,
        "(async () => {\n\"use strict\";\nif (x) { a() } /';/.test(\"a\")\nreturn (42\n);\n})"
    );
}

#[test]
fn tail_return_after_for_await_block() {
    let src_obj = "for await (const x of stream) { a(x); }\n({ b: 2 })";
    let wrapped_obj =
        wrap_cell_tail_return_fn(src_obj).expect("should wrap ({ b: 2 }) after for-await");
    assert_eq!(
        wrapped_obj,
        "(async () => {\n\"use strict\";\nfor await (const x of stream) { a(x); }\nreturn (({ b: 2 })\n);\n})"
    );

    let src_re = "for await (const x of stream) { a(x); } /';/.test(\"a\")\n42";
    let wrapped_re =
        wrap_cell_tail_return_fn(src_re).expect("should wrap 42 after regex following for-await");
    assert_eq!(
        wrapped_re,
        "(async () => {\n\"use strict\";\nfor await (const x of stream) { a(x); } /';/.test(\"a\")\nreturn (42\n);\n})"
    );
}

#[test]
fn arrow_body_allows_regex_and_keeps_call_continuation() {
    let src_re = "const f = () => {}\n/';/.test(\"a\")\n42";
    let wrapped_re =
        wrap_cell_tail_return_fn(src_re).expect("should wrap 42 after regex following arrow body");
    assert_eq!(
        wrapped_re,
        "(async () => {\n\"use strict\";\nconst f = () => {}\n/';/.test(\"a\")\nreturn (42\n);\n})"
    );

    // `const f = () => {}\n(1)` stays a call continuation, not a block-end statement break.
    assert_eq!(wrap_cell_tail_return_fn("const f = () => {}\n(1)"), None);
}

#[test]
fn unary_and_regex_after_block_end_wrap_as_tail_return() {
    let src_plus = "if (true) { f() }\n+1";
    assert_eq!(
        wrap_cell_tail_return_fn(src_plus).as_deref(),
        Some("(async () => {\n\"use strict\";\nif (true) { f() }\nreturn (+1\n);\n})")
    );

    let src_minus = "if (true) { f() }\n-1";
    assert_eq!(
        wrap_cell_tail_return_fn(src_minus).as_deref(),
        Some("(async () => {\n\"use strict\";\nif (true) { f() }\nreturn (-1\n);\n})")
    );

    let src_re = "if (true) { f() }\n/foo/.test(\"foo\")";
    assert_eq!(
        wrap_cell_tail_return_fn(src_re).as_deref(),
        Some(
            "(async () => {\n\"use strict\";\nif (true) { f() }\nreturn (/foo/.test(\"foo\")\n);\n})"
        )
    );

    let src_do = "do { x++ } while (false)\n+1";
    assert_eq!(
        wrap_cell_tail_return_fn(src_do).as_deref(),
        Some("(async () => {\n\"use strict\";\ndo { x++ } while (false)\nreturn (+1\n);\n})")
    );

    // Normal binary continuation after an expression must remain unsplit.
    assert_eq!(wrap_cell_tail_return_fn("const x = 1\n+x"), None);
    assert_eq!(wrap_cell_tail_return_fn("const x = 1\n-x"), None);
    assert_eq!(wrap_cell_tail_return_fn("const x = 10\n/2"), None);
}
