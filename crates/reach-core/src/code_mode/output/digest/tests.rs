// Adapted in part from QwinkleTee/fastsh (MIT License)

use super::bm25::{
    Bm25QueryParams, bm25_query, extract_query_terms, for_each_cjk_ngram, for_each_ident_part,
    settle_fence_bounds,
};
use super::chunks::strip_inline_markdown_links;
use super::profile::{DocProfile, collect_line_spans};
use super::renderers::render_spilled_with_digest;
use super::{CachedStructure, DocKind};
use crate::code_mode::output::wire_fence::FenceTracker;

#[test]
fn classifies_all_seven_doc_kinds_with_comment_guard() {
    // 1. Json (pretty, NDJSON, and giant single-line truncated JSON)
    let pretty_json = "{\n  \"users\": [{\"id\": 1, \"name\": \"alice\"}],\n  \"ok\": true\n}";
    assert_eq!(
        DocProfile::analyze(pretty_json, None, true).kind,
        DocKind::Json
    );

    let ndjson =
        "{\"id\":1,\"ev\":\"start\"}\n{\"id\":2,\"ev\":\"stop\"}\n{\"id\":3,\"ev\":\"done\"}\n";
    let nd_prof = DocProfile::analyze(ndjson, None, true);
    assert_eq!(nd_prof.kind, DocKind::Json);
    assert!(nd_prof.ndjson_bookends.is_some());

    let trunc_json = format!("{{\"items\": [{}", "\"entry\": 123, ".repeat(120));
    assert_eq!(
        DocProfile::analyze(&trunc_json, None, true).kind,
        DocKind::Json
    );

    // Bracketed timestamp single-line log containing `":` must NOT be misclassified as Json!
    let bracket_log = format!(
        "[2026-12-28T10:00:00Z] INFO payload={{\"k\":\"v\"}} {}",
        "x".repeat(1200)
    );
    assert_ne!(
        DocProfile::analyze(&bracket_log, None, true).kind,
        DocKind::Json
    );

    // Two JSON lines followed by 20 prose lines must NOT be misclassified as NDJSON!
    let mixed_prose = format!(
        "{{\"a\":1}}\n{{\"b\":2}}\n{}",
        "Plain prose line that is not json at all.\n".repeat(20)
    );
    assert_ne!(
        DocProfile::analyze(&mixed_prose, None, true).kind,
        DocKind::Json
    );

    // 2. Table (Markdown pipe table & quoted CSV)
    let md_table = "\
| Name | Latency | Status |
| --- | --- | --- |
| alpha | 1.2ms | ok |
| beta | 2.4ms | ok |
| gamma | 0.9ms | ok |
";
    assert_eq!(
        DocProfile::analyze(md_table, None, true).kind,
        DocKind::Table
    );

    let csv = "id,service,region,p99_ms\n1,auth,ap-east,12\n2,relay,us-west,34\n3,core,eu-central,19\n4,worker,ap-east,8\n";
    assert_eq!(DocProfile::analyze(csv, None, true).kind, DocKind::Table);

    // 3. BuildLog (Cargo, Pytest, TSC)
    let cargo_log = "\
   Compiling proc-macro2 v1.0.90
   Compiling syn v2.0.90
   Compiling reach-core v0.4.6 (/repo/crates/reach-core)
error[E0382]: borrow of moved value: `buf`
  --> crates/reach-core/src/lib.rs:42:9
   |
42 |     use_buf(buf);
   |             ^^^ value used here after move
error: could not compile `reach-core` (lib) due to 1 previous error
";
    assert_eq!(
        DocProfile::analyze(cargo_log, None, true).kind,
        DocKind::BuildLog
    );

    let pytest_log = "\
collecting 12 items
collected 12 items
test_auth.py ... ok
test_sync.py ... FAILED
---- test_sync stdout ----
Traceback (most recent call last):
  File \"app.py\", line 10, in test_sync
    assert actual == expected
E   AssertionError: assert 1 == 2
FAIL test_sync.py
";
    let pytest_rendered = render_spilled_with_digest(&pytest_log.repeat(4), 900, Some("_out_1"));
    assert!(
        pytest_rendered.contains("[digest: build_log"),
        "{pytest_rendered}"
    );
    assert!(
        pytest_rendered.contains("E   AssertionError"),
        "{pytest_rendered}"
    );

    let tsc_log = "\
Building TypeScript project
Checking tsconfig.json
src/a.ts(10,5): error TS2322: Type 'number' is not assignable to type 'string'.
src/b.ts(22,9): error TS2345: Argument of type 'null' is not assignable.
Running post-check
";
    assert_eq!(
        DocProfile::analyze(tsc_log, None, true).kind,
        DocKind::BuildLog
    );

    // Source code with `//`, multi-line `/* ... */`, and Python `# error:` comments must NOT be BuildLog!
    let code_with_err_comments = "\
// error: cannot borrow as mutable when Compiling state is active
/*
   error[E0502]: multi-line block comment interior without leading star
   Compiling fake chatter inside block comment
   Running fake chatter inside block comment
*/
pub struct Engine {
    state: u32,
}

impl Engine {
    pub fn run_step(&mut self) -> bool {
        // error: fallback note
        self.state += 1;
        true
    }
}

pub fn init_engine() -> Engine {
    Engine { state: 0 }
}
";
    assert_eq!(
        DocProfile::analyze(code_with_err_comments, None, true).kind,
        DocKind::Code
    );

    let py_with_hash_err_comments = "\
# error: invalid configuration fallback note
# Compiling internal state machine
# Running health probe
def start_worker():
    return True

def stop_worker():
    return False

class Supervisor:
    pass
";
    assert_eq!(
        DocProfile::analyze(py_with_hash_err_comments, None, true).kind,
        DocKind::Code
    );

    // 4. Markdown (all 8+1 boilerplate headings + child inheritance + sibling recovery)
    let md = "\
# Crate Overview
High-speed execution plane.

## Architecture
Runs an isolated V8 worker sandbox.

```rust
pub fn demo() {}
```

## Trait Implementations
### impl Clone for Hand
Copies handle.

## Auto Trait Implementations
Auto send/sync.

## Blanket Implementations
Blanket into/from.

## Synthetic Implementations
Unpin docs.

## References
Paper citations.

## Bibliography
Book list.

## Footnotes
Footnote 1.

## External Links
Link list.

## See Also
- [Fastsh](https://example.com)

## Recovery Section
Normal non-boilerplate section after See Also!
";
    let md_prof = DocProfile::analyze(md, None, true);
    assert_eq!(md_prof.kind, DocKind::Markdown);
    let recovery = md_prof
        .chunks
        .iter()
        .find(|c| c.heading == "Recovery Section")
        .expect("Recovery Section chunk");
    assert!(
        !recovery.is_boilerplate,
        "sibling heading after boilerplate must reset is_boilerplate=false"
    );
    let boiler_cnt = md_prof.chunks.iter().filter(|c| c.is_boilerplate).count();
    assert_eq!(boiler_cnt, 10);

    // 5. Diff & Flat & kind_hint branches
    let diff = "\
diff --git a/src/lib.rs b/src/lib.rs
index 1111111..2222222 100644
--- a/src/lib.rs
+++ b/src/lib.rs
@@ -10,4 +10,5 @@ pub fn demo() {
     let a = 1;
+    let b = 2;
 }
";
    assert_eq!(DocProfile::analyze(diff, None, true).kind, DocKind::Diff);

    let flat = "Just a plain unstructured stream of log notes.\nNothing tabular or code-like here.\nAnother sentence.\n";
    assert_eq!(DocProfile::analyze(flat, None, true).kind, DocKind::Flat);
    assert_eq!(
        DocProfile::analyze(
            "error: command exited 1\nplain output\n",
            Some("failed"),
            false
        )
        .kind,
        DocKind::Flat
    );
    assert_eq!(
        DocProfile::analyze(
            "# Doc With Code\npub fn a() {}\npub fn b() {}\npub fn c() {}\n",
            Some("md"),
            false
        )
        .kind,
        DocKind::Markdown
    );
    assert_eq!(
        DocProfile::analyze("error: daemon crashed\ndetails\n", Some("log"), false).kind,
        DocKind::BuildLog
    );
}

#[test]
fn inline_link_stripper_handles_nested_brackets_and_wikipedia_parens() {
    assert_eq!(
        strip_inline_markdown_links(
            "See [Rust](https://en.wikipedia.org/wiki/Rust_(programming_language)) §"
        ),
        "See Rust"
    );
    assert_eq!(
        strip_inline_markdown_links("[outer [inner]](https://example.com/a(b)c) ¶"),
        "outer [inner]"
    );
}

#[test]
fn cached_structure_applies_to_rejects_length_monotonicity_and_utf8_mismatches() {
    let text = "# 标题一\n正文内容🚀\n\n## 第二节\n更多中文说明\n";
    let prof = DocProfile::analyze(text, None, true);
    let mut cached = CachedStructure::from_profile(&prof);
    assert!(cached.applies_to(text));
    assert!(!cached.applies_to(&format!("{text}extra")));

    cached.chunks[0].byte_end = 3;
    assert!(
        !cached.applies_to(text),
        "mid-codepoint UTF-8 boundary must be rejected"
    );
}

#[test]
fn tokenizer_splits_identifiers_acronyms_versions_and_cjk_ngrams() {
    let mut parts = Vec::new();
    for_each_ident_part("parseHTTPServerV2Config", |t| parts.push(t.to_owned()));
    for expected in ["parse", "http", "server", "v2", "config"] {
        assert!(parts.contains(&expected.to_owned()), "{parts:?}");
    }

    parts.clear();
    for_each_ident_part("snake_case_sha256", |t| parts.push(t.to_owned()));
    for expected in ["snake", "case", "sha256", "sha", "256"] {
        assert!(parts.contains(&expected.to_owned()), "{parts:?}");
    }

    let mut cjk = Vec::new();
    for_each_cjk_ngram("语义蒸馏𠀀", |t| cjk.push(t));
    for expected in [
        "语",
        "义",
        "蒸",
        "馏",
        "𠀀",
        "语义",
        "义蒸",
        "蒸馏",
        "馏𠀀",
        "语义蒸馏𠀀",
    ] {
        assert!(cjk.contains(&expected), "missing {expected} in {cjk:?}");
    }

    let stop_only = extract_query_terms("what is the how and with");
    assert!(!stop_only.is_empty(), "stopword-only query must fall back");
}

#[test]
fn bm25_handles_tilde_4backtick_2line_fences_0match_pagination_and_4byte_utf8() {
    // 1. Tilde `~~~` fence and 4-backtick ```` wrapping 3-backtick ```
    let mut tilde_doc = String::from("# Tilde Code\n~~~python\n");
    for i in 0..120 {
        if i == 60 {
            tilde_doc.push_str("def tilde_fence_target_v2(): return 42\n");
        } else {
            tilde_doc.push_str(&format!("def pad_fn_{i}(): return {i}\n"));
        }
    }
    tilde_doc.push_str("~~~\n\n## Quad Backtick\n````markdown\nExample:\n```rust\nfn quad_nested_target() {}\n```\n````\n");

    for q in ["tilde_fence_target_v2", "quad_nested_target"] {
        let hit = bm25_query(
            &tilde_doc,
            &Bm25QueryParams {
                query: q,
                offset: 1,
                limit: Some(1),
                context: 0,
                max_bytes: 1100,
            },
        )
        .expect("fence query");
        assert!(hit.contains(q), "{hit}");
        let mut ft = FenceTracker::new();
        ft.feed_str(&hit);
        assert!(!ft.is_open(), "unclosed fence for {q}:\n{hit}");
    }

    // 2. 2-line document with opening ```js on line 1 and >3KB minified JS on line 2 (R2-F1)
    let two_line_fence = format!(
        "```js\n{};function minifiedTwoLineTarget(){{return 7;}};{}",
        "var a=1;".repeat(250),
        "var b=2;".repeat(250)
    );
    let two_hit = bm25_query(
        &two_line_fence,
        &Bm25QueryParams {
            query: "minifiedTwoLineTarget",
            offset: 1,
            limit: Some(1),
            context: 0,
            max_bytes: 1200,
        },
    )
    .expect("2-line fence query");
    assert!(two_hit.contains("minifiedTwoLineTarget"), "{two_hit}");
    let mut ft = FenceTracker::new();
    ft.feed_str(&two_hit);
    assert!(!ft.is_open(), "2-line fence left unclosed:\n{two_hit}");

    // 3. 4-byte Extension-B CJK (`𠀀`) + Emoji (`🚀`) + non-ASCII uppercase (`ÜberKernel`) on single-line boundary
    let single_4b = format!(
        "{{\"pad\":\"{}\",\"key\":\"𠀀🚀ÜberKernel_命中_𠀀🚀\",\"tail\":\"{}\"}}",
        "𠀀🚀".repeat(400),
        "𠀀🚀".repeat(400)
    );
    let hit_4b = bm25_query(
        &single_4b,
        &Bm25QueryParams {
            query: "überkernel 命中",
            offset: 1,
            limit: Some(1),
            context: 0,
            max_bytes: 512,
        },
    )
    .expect("4-byte boundary bm25");
    assert!(hit_4b.contains("ÜberKernel_命中"), "{hit_4b}");

    // 4. 0-match fallback structure map (normal and tiny budget)
    let zero_hit = bm25_query(
        &tilde_doc,
        &Bm25QueryParams {
            query: "completely_absent_token_9999",
            offset: 1,
            limit: Some(3),
            context: 0,
            max_bytes: 2048,
        },
    )
    .expect("0-match fallback");
    assert!(zero_hit.contains("[bm25: 0 matches"), "{zero_hit}");
    assert!(zero_hit.contains("Tilde Code"), "{zero_hit}");

    let zero_tiny = bm25_query(
        &tilde_doc,
        &Bm25QueryParams {
            query: "completely_absent_token_9999",
            offset: 1,
            limit: Some(3),
            context: 0,
            max_bytes: 29,
        },
    )
    .expect("tiny 0-match");
    assert!(zero_tiny.len() <= 29);

    // 5. Pagination (`offset`, `limit`, `Unshown`, `offset > total`, `limit: 0`)
    let mut many_secs = String::new();
    for i in 1..=12 {
        many_secs.push_str(&format!(
            "## Checkpoint Section {i}\nContains checkpoint_alpha token in section {i}.\n\n"
        ));
    }
    let page1 = bm25_query(
        &many_secs,
        &Bm25QueryParams {
            query: "checkpoint_alpha",
            offset: 1,
            limit: Some(2),
            context: 0,
            max_bytes: 4096,
        },
    )
    .expect("page1");
    assert!(
        page1.contains("[Unshown (10 more matches, next_offset=3):"),
        "{page1}"
    );
    let page2 = bm25_query(
        &many_secs,
        &Bm25QueryParams {
            query: "checkpoint_alpha",
            offset: 3,
            limit: Some(2),
            context: 0,
            max_bytes: 4096,
        },
    )
    .expect("page2");
    assert!(!page2.is_empty() && page2 != page1);
    let page_oob = bm25_query(
        &many_secs,
        &Bm25QueryParams {
            query: "checkpoint_alpha",
            offset: 99,
            limit: Some(2),
            context: 0,
            max_bytes: 4096,
        },
    )
    .expect("oob");
    assert!(page_oob.is_empty());
    let page_zero = bm25_query(
        &many_secs,
        &Bm25QueryParams {
            query: "checkpoint_alpha",
            offset: 1,
            limit: Some(0),
            context: 0,
            max_bytes: 4096,
        },
    )
    .expect("limit 0");
    assert!(page_zero.is_empty());

    // Direct settle_fence_bounds check
    let sample = "para line 1\nanchor match line\n```rust\nlet inside = 1;\nlet more = 2;\n```\n";
    let spans = collect_line_spans(sample);
    let (lo, hi) = settle_fence_bounds(sample, &spans, 0, 2, 1, 30, 35);
    assert_eq!((lo, hi), (0, 1));
}

#[test]
fn build_log_55_45_split_quoted_csv_truncated_json_and_micro_budgets_never_panic() {
    // 1. 30 diagnostic blocks triggering 55% head / 45% tail split
    let mut multi_err_log = String::from("   Compiling workspace v0.1.0\n");
    for i in 1..=30 {
        multi_err_log.push_str(&format!(
            "   Checking mod_{i} v0.1.0\nerror[E0382]: borrow error #{i}\n  --> src/m_{i}.rs:{i}:5\n   |\n{i} |     drop_val(x);\n   |              ^ moved #{i}\n"
        ));
    }
    let split_log = render_spilled_with_digest(&multi_err_log, 1300, Some("_out_1"));
    assert!(split_log.len() <= 1300, "len={}", split_log.len());
    assert!(split_log.contains("[digest: build_log"), "{split_log}");
    assert!(split_log.contains("blocks omitted]"), "{split_log}");
    assert!(split_log.contains("borrow error #1"), "{split_log}");
    assert!(split_log.contains("borrow error #30"), "{split_log}");

    // Single 80-line traceback block exceeding small budget exercises partial first-block fallback
    let mut giant_panic =
        String::from("   Running tests/panic.rs\nthread 'main' panicked at 'boom':\n");
    for i in 0..80 {
        giant_panic.push_str(&format!("   {i}: backtrace::frame_{i} at src/lib.rs:{i}\n"));
    }
    let panic_digest = render_spilled_with_digest(&giant_panic, 700, Some("_out_2"));
    assert!(panic_digest.len() <= 700);
    assert!(panic_digest.contains("panicked"), "{panic_digest}");

    // 2. Quoted CSV with embedded commas and escaped `""` quotes
    let mut quoted_csv = String::from("id,name,notes\n");
    for i in 1..=90 {
        quoted_csv.push_str(&format!(
            "{i},\"User, #{i}\",\"said \"\"hello, world\"\" #{i}\"\n"
        ));
    }
    let csv_digest = render_spilled_with_digest(&quoted_csv, 900, Some("_out_3"));
    assert!(csv_digest.len() <= 900);
    assert!(csv_digest.contains("[digest: table (csv,"), "{csv_digest}");
    assert!(csv_digest.contains("rows omitted"), "{csv_digest}");
    assert!(csv_digest.contains("90,\"User, #90\""), "{csv_digest}");

    // 3. Truncated unclosed JSON with escaped quotes, nested object, and >48B UTF-8 key
    let long_cjk_key = "超长中文顶层键名称用于验证截断边界安全_".repeat(3);
    let unclosed_json = format!(
        "{{\"escaped\\\"key\": 1, \"nested\": {{\"inner_ignored\": true}}, \"{long_cjk_key}\": [{}",
        "12345, ".repeat(200)
    );
    let unclosed_digest = render_spilled_with_digest(&unclosed_json, 900, Some("_out_4"));
    assert!(unclosed_digest.len() <= 900);
    assert!(
        unclosed_digest.contains("[digest: json (large/unclosed"),
        "{unclosed_digest}"
    );
    assert!(unclosed_digest.contains("top keys:"), "{unclosed_digest}");
    let unclosed_hdr = unclosed_digest.lines().next().expect("header");
    assert!(!unclosed_hdr.contains("inner_ignored"), "{unclosed_hdr}");

    // 4. Micro-budget sweep across multi-byte CJK/Emoji payloads (zero panic, valid UTF-8, fence-closed)
    let cjk_md = format!(
        "# 标题𠀀🚀\n```rust\nlet x = \"中文𠀀🚀\";\n```\n## 第二节\n{}\n",
        "多字节边界压力测试𠀀🚀".repeat(80)
    );
    for cap in [0, 1, 3, 4, 7, 15, 63, 96, 119, 479, 480, 520] {
        let out = render_spilled_with_digest(&cjk_md, cap, Some("_out_1"));
        assert!(out.len() <= cap, "cap={cap}, len={}", out.len());
        let bm = bm25_query(
            &cjk_md,
            &Bm25QueryParams {
                query: "中文 压力测试",
                offset: 1,
                limit: Some(1),
                context: 0,
                max_bytes: cap,
            },
        )
        .expect("micro bm25");
        assert!(bm.len() <= cap, "bm cap={cap}, len={}", bm.len());
        let mut ft = FenceTracker::new();
        ft.feed_str(&bm);
        assert!(
            !ft.is_open(),
            "micro bm25 unclosed fence at cap={cap}: {bm:?}"
        );
    }

    // 5. Under-budget rendered_body containing an unclosed CommonMark fence (Markdown preview & BuildLog)
    // must still close the fence before appending `spill_footer`.
    let unclosed_md = format!(
        "# Intro\n```rust\nfn unclosed_preview() {{\n    let a = 1;\n{}\n```\n## Section Two\nMore notes.\n",
        "    let pad_line = 42;\n".repeat(160)
    );
    let md_out = render_spilled_with_digest(&unclosed_md, 1600, Some("_out_5"));
    assert!(md_out.len() <= 1600);
    let mut ft_md = FenceTracker::new();
    ft_md.feed_str(&md_out);
    assert!(
        !ft_md.is_open(),
        "Markdown preview leaked unclosed fence into footer:\n{md_out}"
    );

    let mut unclosed_build_log = String::new();
    for i in 1..=90 {
        unclosed_build_log.push_str(&format!("   Compiling dep_{i} v0.1.0\n"));
    }
    unclosed_build_log.push_str(
        "error[E0308]: mismatched types\n --> src/lib.rs:10:5\n```rust\nfn broken_example() {\n   Compiling after_err v0.1.0\nerror: could not compile `demo`\n",
    );
    let log_out = render_spilled_with_digest(&unclosed_build_log, 2200, Some("_out_6"));
    assert!(log_out.len() <= 2200);
    let mut ft_log = FenceTracker::new();
    ft_log.feed_str(&log_out);
    assert!(
        !ft_log.is_open(),
        "BuildLog digest leaked unclosed fence into footer:\n{log_out}"
    );
}

#[test]
fn diff_preamble_plain_multifile_and_two_line_fence_satisfy_cached_structure_contract() {
    // 1. `git show` diff with commit message preamble before `diff --git`
    let git_show = "\
commit deadbeef12345678
Author: Builder <dev@example.com>

    fix(cache): stabilize hardlink eviction token

diff --git a/src/a.rs b/src/a.rs
--- a/src/a.rs
+++ b/src/a.rs
@@ -1,3 +1,4 @@
 fn a() {}
+fn a_new() {}
";
    let show_prof = DocProfile::analyze(git_show, None, true);
    assert_eq!(show_prof.kind, DocKind::Diff);
    assert!(
        CachedStructure::from_profile(&show_prof).applies_to(git_show),
        "git show diff with preamble must pass CachedStructure::applies_to"
    );
    let header_hit = bm25_query(
        git_show,
        &Bm25QueryParams {
            query: "hardlink eviction token",
            offset: 1,
            limit: Some(2),
            context: 0,
            max_bytes: 2048,
        },
    )
    .expect("bm25 finds diff preamble");
    assert!(
        header_hit.contains("hardlink eviction token"),
        "{header_hit}"
    );

    // 2. Multi-file plain `diff -u` (no `diff --git`) attributes second file's hunk properly
    let plain_multi = "\
--- a/one.rs
+++ b/one.rs
@@ -1,2 +1,3 @@
 fn one() {}
+fn one_b() {}
--- a/two.rs
+++ b/two.rs
@@ -10,2 +10,3 @@
 fn two() {}
+fn two_unique_marker() {}
";
    let pm_prof = DocProfile::analyze(plain_multi, None, true);
    assert_eq!(pm_prof.kind, DocKind::Diff);
    assert!(CachedStructure::from_profile(&pm_prof).applies_to(plain_multi));
    let two_hit = bm25_query(
        plain_multi,
        &Bm25QueryParams {
            query: "two_unique_marker",
            offset: 1,
            limit: Some(1),
            context: 0,
            max_bytes: 2048,
        },
    )
    .expect("bm25 finds second file");
    assert!(
        two_hit.contains("two.rs > @@ -10,2 +10,3 @@"),
        "expected two.rs breadcrumb, got:\n{two_hit}"
    );

    // 3. 2-line fenced minified JS preserves CachedStructure monotonicity and wraps L2 in ```js
    let two_line_fence = format!(
        "```js\n{};function midLineMinifiedNeedle(){{return 9;}};{}",
        "var x=1;".repeat(260),
        "var y=2;".repeat(260)
    );
    let tf_prof = DocProfile::analyze(&two_line_fence, None, true);
    assert!(
        CachedStructure::from_profile(&tf_prof).applies_to(&two_line_fence),
        "2-line minified fenced payload must satisfy CachedStructure::applies_to"
    );
    let tf_hit = bm25_query(
        &two_line_fence,
        &Bm25QueryParams {
            query: "midLineMinifiedNeedle",
            offset: 1,
            limit: Some(1),
            context: 0,
            max_bytes: 1200,
        },
    )
    .expect("2-line fence hit");
    assert!(
        tf_hit.contains("```js\n"),
        "expected ```js wrapper:\n{tf_hit}"
    );
    assert!(tf_hit.contains("midLineMinifiedNeedle"), "{tf_hit}");
    let mut ft = FenceTracker::new();
    ft.feed_str(&tf_hit);
    assert!(!ft.is_open(), "2-line fence left unclosed:\n{tf_hit}");
}

#[test]
fn strip_inline_markdown_links_bounds_adversarial_unclosed_brackets_in_linear_time() {
    let started = std::time::Instant::now();
    let adversarial = format!(
        "# {}\n{}\n{}\n",
        "[".repeat(120_000),
        "[label](".repeat(30_000),
        "[".repeat(200_000)
    );
    let rendered = render_spilled_with_digest(&adversarial, 1200, Some("_out_adv"));
    assert!(rendered.len() <= 1200);
    assert!(
        started.elapsed() < std::time::Duration::from_millis(500),
        "adversarial unclosed bracket spill took too long: {:?}",
        started.elapsed()
    );

    // UTF-16BE file containing U+0A41 (high byte 0x0A) reports exact logical lines on OCC conflict.
    let mut utf16be = vec![0xFEu8, 0xFFu8];
    for ch in "੡_line1\n੡_line2\n".encode_utf16() {
        utf16be.extend_from_slice(&ch.to_be_bytes());
    }
    let err = crate::changes::verify("00000000", &utf16be).expect_err("must conflict");
    assert!(
        err.message.contains("(2 lines,"),
        "expected exact 2 UTF-16 lines in OCC conflict error, got: {}",
        err.message
    );
}
