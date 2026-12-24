//! Deterministic chaos and property-based tests for State Machine 2:
//! VT / Terminal Output stream retention, paging, and screen buffer invariants.

use super::prng_tests::Rng;
use crate::error::Code;
use crate::terminal_output::Output;
use base64::Engine;
use std::collections::VecDeque;

const BASE_SEED: u64 = 0x5445_524D_5F56_5432;

fn decode_b64(data: &str, seed: u64, iter: usize) -> Vec<u8> {
    base64::engine::general_purpose::STANDARD
        .decode(data)
        .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: invalid base64 page: {e}"))
}

fn read_all_stream_bytes(
    out: &Output,
    start_cursor: u64,
    limit: usize,
    seed: u64,
    iter: usize,
) -> Vec<u8> {
    let mut cursor = start_cursor;
    let mut collected = Vec::new();
    let max_steps = out.end() as usize + 4;
    let mut steps = 0usize;

    loop {
        assert!(
            steps <= max_steps,
            "seed={seed:#x} iter={iter}: stream paging exceeded step bound ({steps} > {max_steps})"
        );
        let page = out
            .stream_encoded(cursor, limit, crate::types::OutputEncoding::Base64)
            .unwrap_or_else(|e| {
                panic!("seed={seed:#x} iter={iter}: stream({cursor}, {limit}) failed: {e}")
            });
        assert!(
            page.next_cursor >= page.oldest_cursor && page.next_cursor <= page.end_cursor,
            "seed={seed:#x} iter={iter}: cursor bounds violated: next={} oldest={} end={}",
            page.next_cursor,
            page.oldest_cursor,
            page.end_cursor
        );
        let chunk = decode_b64(page.data_base64.as_deref().unwrap_or(""), seed, iter);
        let expected_next = cursor.max(page.oldest_cursor) + chunk.len() as u64;
        assert_eq!(
            page.next_cursor, expected_next,
            "seed={seed:#x} iter={iter}: next_cursor mismatch"
        );
        assert_eq!(
            page.has_more,
            page.next_cursor < page.end_cursor,
            "seed={seed:#x} iter={iter}: has_more mismatch"
        );
        collected.extend_from_slice(&chunk);
        if !page.has_more {
            break;
        }
        assert!(
            page.next_cursor > cursor.max(page.oldest_cursor),
            "seed={seed:#x} iter={iter}: stream paging failed to make forward progress"
        );
        cursor = page.next_cursor;
        steps += 1;
    }

    collected
}

/// Finds the first index in `bytes` that begins a valid UTF-8 codepoint.
fn first_utf8_boundary(bytes: &[u8]) -> usize {
    for (i, &b) in bytes.iter().enumerate() {
        if (b & 0xC0) != 0x80 {
            return i;
        }
    }
    bytes.len()
}

#[test]
fn chaos_utf8_chunk_split_reassembly() {
    const ITERS: usize = 200;

    // Targeted multi-byte split check (3-byte CJK, 4-byte emoji, combining mark).
    let mut fixed = Output::new(8, 40, 256);
    let sample = "東京🙂e\u{0301}한글🚀";
    for b in sample.as_bytes().chunks(1) {
        fixed.push(b);
    }
    let screen = fixed.screen(None, 0, 8, 0).unwrap().unwrap();
    assert!(
        screen.lines[0].contains("東京🙂") && screen.lines[0].contains("한글🚀"),
        "seed={BASE_SEED:#x} iter=0: 1-byte split corrupted screen line: {:?}",
        screen.lines[0]
    );
    let reassembled = read_all_stream_bytes(&fixed, 0, 3, BASE_SEED, 0);
    assert_eq!(
        std::str::from_utf8(&reassembled).unwrap(),
        sample,
        "seed={BASE_SEED:#x} iter=0: reassembled UTF-8 mismatch"
    );

    for iter in 0..ITERS {
        let seed = BASE_SEED.wrapping_add(0x1000 + iter as u64);
        let mut rng = Rng::new(seed);
        let text = rng.utf8_text(20, 120);
        let raw = text.as_bytes();
        let rows = *rng.choose(&[1u16, 4, 10, 24]);
        let cols = *rng.choose(&[1u16, 16, 40, 80]);
        let cap = raw.len() + 64;
        let mut out = Output::new(rows, cols, cap);

        // Choose fixed small splits (1, 2, 3, 5) or random splits.
        let mut pos = 0usize;
        let fixed_step = match iter % 5 {
            0 => Some(1usize),
            1 => Some(2usize),
            2 => Some(3usize),
            3 => Some(5usize),
            _ => None,
        };
        while pos < raw.len() {
            let step = fixed_step.unwrap_or_else(|| rng.gen_range(1, 12));
            let end = (pos + step).min(raw.len());
            out.push(&raw[pos..end]);
            pos = end;
        }

        let page_limit = rng.gen_range(1, 17);
        let got = read_all_stream_bytes(&out, 0, page_limit, seed, iter);
        assert_eq!(
            got, raw,
            "seed={seed:#x} iter={iter}: raw stream bytes diverged after UTF-8 chunk splitting"
        );
        let decoded = std::str::from_utf8(&got).unwrap_or_else(|e| {
            panic!("seed={seed:#x} iter={iter}: invalid UTF-8 after reassembly: {e}")
        });
        assert_eq!(
            decoded, text,
            "seed={seed:#x} iter={iter}: decoded UTF-8 string mismatch"
        );

        let snap = out
            .screen(None, 0, rows, 0)
            .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: screen() failed: {e}"))
            .unwrap_or_else(|| {
                panic!("seed={seed:#x} iter={iter}: expected initial screen snapshot")
            });
        assert_eq!(
            snap.rows, rows,
            "seed={seed:#x} iter={iter}: row count mismatch"
        );
        assert_eq!(
            snap.cols, cols,
            "seed={seed:#x} iter={iter}: col count mismatch"
        );
        assert!(
            // VT100 deferred-wrap places cursor.1 == cols at the right margin
            snap.cursor.0 < snap.rows && snap.cursor.1 <= snap.cols,
            "seed={seed:#x} iter={iter}: cursor out of bounds: {:?} vs ({}, {})",
            snap.cursor,
            snap.rows,
            snap.cols
        );
    }
}

#[test]
fn chaos_ansi_malformed_resize_and_screen_invariants() {
    const ITERS: usize = 300;
    const SIZES: &[(u16, u16)] = &[(0, 0), (1, 1), (1, 80), (24, 1), (80, 24), (200, 60)];
    const EXTRA_CTRL: &[&[u8]] = &[
        b"\x1b[?1049h",
        b"\x1b[?1049l",
        b"\x1b[9999;9999H",
        b"\x1b[0;0H",
        b"\x1b[6n",
        b"\x1b[5n",
        b"\x1b[c",
        b"\x1b[>c",
        b"\x1b]10;?\x07",
        b"\x1b]11;?\x1b\\",
        b"\x1bP\x90\x00truncated",
        b"\x00\x00\r\noverwrite\r\x1b[K",
    ];

    for iter in 0..ITERS {
        let seed = BASE_SEED.wrapping_add(0x2000 + iter as u64);
        let mut rng = Rng::new(seed);
        let (init_r, init_c) = *rng.choose(SIZES);
        let cap = *rng.choose(&[16usize, 64, 256, 1024]);
        let mut out = Output::new(init_r, init_c, cap);
        let mut expected_rows = init_r.max(1);
        let mut expected_cols = init_c.max(1);

        let stream_len = rng.gen_range(200, 1000);
        let mut data = rng.ansi_stream(stream_len);
        if rng.gen_bool(1, 2) {
            for _ in 0..rng.gen_range(1, 6) {
                data.extend_from_slice(rng.choose(EXTRA_CTRL));
            }
        }
        if rng.gen_bool(1, 3) {
            let noise_len = rng.gen_range(1, 64);
            data.extend_from_slice(&rng.bytes(noise_len));
        }

        let mut pos = 0usize;
        while pos < data.len() {
            let step = rng.gen_range(1, 48);
            let end = (pos + step).min(data.len());
            let replies = out.push(&data[pos..end]);
            assert!(
                replies.len() <= 16,
                "seed={seed:#x} iter={iter}: response queue exceeded cap: {}",
                replies.len()
            );
            pos = end;

            if rng.gen_bool(1, 8) {
                let (nr, nc) = *rng.choose(SIZES);
                out.resize(nr, nc);
                expected_rows = nr.max(1);
                expected_cols = nc.max(1);
            }
        }

        // Touch mode accessors to ensure they never panic after malformed sequences.
        let _ = out.bracketed_paste();
        let _ = out.application_cursor();

        // Version cache must be deterministic across repeated reads.
        let v1 = out.screen_version();
        let v2 = out.screen_version();
        assert_eq!(
            v1, v2,
            "seed={seed:#x} iter={iter}: screen_version cache diverged"
        );

        // Unchanged screen read returns Ok(None).
        let unchanged = out
            .screen(Some(&v1), 0, expected_rows, 0)
            .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: screen(since) failed: {e}"));
        assert!(
            unchanged.is_none(),
            "seed={seed:#x} iter={iter}: expected None for unchanged screen version"
        );

        // Out-of-bounds start_row must fail with InvalidArguments.
        let oob = out.screen(None, expected_rows, 1, 0);
        assert!(
            matches!(oob, Err(ref e) if e.code == Code::InvalidArguments),
            "seed={seed:#x} iter={iter}: expected InvalidArguments for start_row={expected_rows}"
        );

        // Full screen paging terminates cleanly and respects dimensions.
        let mut start_row = 0u16;
        let mut page_rows = 0usize;
        let max_rows = rng.gen_range(1, (expected_rows as usize).min(20) + 1) as u16;
        let mut steps = 0u16;
        loop {
            assert!(
                steps <= expected_rows,
                "seed={seed:#x} iter={iter}: screen row paging exceeded terminal height"
            );
            let snap = out
                .screen(None, start_row, max_rows, 0)
                .unwrap_or_else(|e| {
                    panic!(
                        "seed={seed:#x} iter={iter}: screen({start_row}, {max_rows}) failed: {e}"
                    )
                })
                .unwrap_or_else(|| panic!("seed={seed:#x} iter={iter}: missing screen page"));
            assert_eq!(
                snap.rows, expected_rows,
                "seed={seed:#x} iter={iter}: rows mismatch"
            );
            assert_eq!(
                snap.cols, expected_cols,
                "seed={seed:#x} iter={iter}: cols mismatch"
            );
            assert!(
                // VT100 deferred-wrap places cursor.1 == cols at the right margin
                snap.cursor.0 < snap.rows && snap.cursor.1 <= snap.cols,
                "seed={seed:#x} iter={iter}: cursor out of bounds: {:?} vs ({}, {})",
                snap.cursor,
                snap.rows,
                snap.cols
            );
            page_rows += snap.lines.len();
            match snap.next_row {
                Some(next) => {
                    assert!(
                        next > start_row && next < expected_rows,
                        "seed={seed:#x} iter={iter}: next_row did not advance safely: start={start_row} next={next} rows={expected_rows}"
                    );
                    start_row = next;
                }
                None => break,
            }
            steps += 1;
        }
        assert_eq!(
            page_rows, expected_rows as usize,
            "seed={seed:#x} iter={iter}: paged line count mismatch"
        );
    }
}

#[test]
fn chaos_retention_cap_overflow_and_base64_paging() {
    const ITERS: usize = 150;
    const CAPS: &[usize] = &[0, 1, 7, 16, 64, 256, 1024];
    const LIMITS: &[usize] = &[1, 2, 3, 7, 13, 32, 128];

    for iter in 0..ITERS {
        let seed = BASE_SEED.wrapping_add(0x3000 + iter as u64);
        let mut rng = Rng::new(seed);
        let cap = *rng.choose(CAPS);
        let limit = *rng.choose(LIMITS);
        let mut out = Output::new(12, 60, cap);

        let mut shadow = VecDeque::<u8>::new();
        let mut total_pushed = 0u64;
        let mut prev_oldest = 0u64;
        let mut prev_end = 0u64;

        let chunks = rng.gen_range(4, 18);
        let target_total = cap.saturating_mul(3).max(64);
        for c_idx in 0..chunks {
            let chunk = match rng.next_usize(3) {
                0 => {
                    let n = rng.gen_range(1, target_total / 2 + 2);
                    rng.bytes(n)
                }
                1 => rng.utf8_text(4, 32).into_bytes(),
                _ => {
                    let n = rng.gen_range(8, 80);
                    rng.ansi_stream(n)
                }
            };
            out.push(&chunk);
            total_pushed += chunk.len() as u64;
            if chunk.len() >= cap {
                shadow.clear();
                shadow.extend(&chunk[chunk.len() - cap..]);
            } else {
                let drop_n = (shadow.len() + chunk.len()).saturating_sub(cap);
                shadow.drain(..drop_n);
                shadow.extend(&chunk);
            }

            let probe = out.stream(out.end(), limit).unwrap_or_else(|e| {
                panic!("seed={seed:#x} iter={iter} chunk={c_idx}: end probe failed: {e}")
            });
            assert_eq!(
                probe.end_cursor, total_pushed,
                "seed={seed:#x} iter={iter} chunk={c_idx}: end_cursor mismatch"
            );
            let expected_oldest = total_pushed - shadow.len() as u64;
            assert_eq!(
                probe.oldest_cursor, expected_oldest,
                "seed={seed:#x} iter={iter} chunk={c_idx}: oldest_cursor mismatch"
            );
            assert!(
                probe.end_cursor - probe.oldest_cursor <= cap as u64,
                "seed={seed:#x} iter={iter} chunk={c_idx}: retention cap exceeded"
            );
            assert!(
                probe.oldest_cursor >= prev_oldest && probe.end_cursor >= prev_end,
                "seed={seed:#x} iter={iter} chunk={c_idx}: cursors regressed"
            );
            prev_oldest = probe.oldest_cursor;
            prev_end = probe.end_cursor;
        }

        // Cursor ahead of end must return CursorInvalid.
        let ahead = out.stream(total_pushed + 1, limit);
        assert!(
            matches!(ahead, Err(ref e) if e.code == Code::CursorInvalid),
            "seed={seed:#x} iter={iter}: expected CursorInvalid for cursor={}",
            total_pushed + 1
        );

        // Gap reporting when cursor 0 has been dropped.
        let first = out.stream(0, limit).unwrap_or_else(|e| {
            panic!("seed={seed:#x} iter={iter}: stream(0, {limit}) failed: {e}")
        });
        if first.oldest_cursor > 0 {
            let gap = first.gap.as_ref().unwrap_or_else(|| {
                panic!(
                    "seed={seed:#x} iter={iter}: expected gap when oldest={}",
                    first.oldest_cursor
                )
            });
            assert_eq!(gap.from, 0, "seed={seed:#x} iter={iter}: gap.from mismatch");
            assert_eq!(
                gap.to, first.oldest_cursor,
                "seed={seed:#x} iter={iter}: gap.to mismatch"
            );
        } else {
            assert!(
                first.gap.is_none(),
                "seed={seed:#x} iter={iter}: unexpected gap when oldest_cursor == 0"
            );
        }

        // Exact byte-for-byte base64 paging over the retained window.
        let expected_bytes: Vec<u8> = shadow.into_iter().collect();
        let actual_bytes = read_all_stream_bytes(&out, 0, limit, seed, iter);
        assert_eq!(
            actual_bytes, expected_bytes,
            "seed={seed:#x} iter={iter}: concatenated base64 pages did not match retained bytes"
        );
    }
}

#[test]
fn chaos_retention_utf8_and_scrollback_paging() {
    const ITERS: usize = 80;

    for iter in 0..ITERS {
        let seed = BASE_SEED.wrapping_add(0x4000 + iter as u64);
        let mut rng = Rng::new(seed);
        let rows = *rng.choose(&[2u16, 4, 8]);
        let cols = *rng.choose(&[20u16, 40, 80]);
        let cap = *rng.choose(&[64usize, 192, 512]);
        let mut out = Output::new(rows, cols, cap);
        let mut all_pushed = Vec::new();

        let line_count = rng.gen_range(20, 140);
        for i in 0..line_count {
            let text = rng.utf8_text(6, 28).replace(['\r', '\n'], " ");
            let line = format!("{i:03}:{text}\r\n");
            out.push(line.as_bytes());
            all_pushed.extend_from_slice(line.as_bytes());
        }

        // Full retained raw bytes match trailing slice of pushed UTF-8 stream.
        let limit = rng.gen_range(3, 25);
        let retained = read_all_stream_bytes(&out, 0, limit, seed, iter);
        let expected_tail = &all_pushed[all_pushed.len().saturating_sub(cap)..];
        assert_eq!(
            retained, expected_tail,
            "seed={seed:#x} iter={iter}: retained window mismatch"
        );

        // Skipping any partial leading continuation bytes yields clean valid UTF-8.
        let boundary = first_utf8_boundary(&retained);
        std::str::from_utf8(&retained[boundary..]).unwrap_or_else(|e| {
            panic!("seed={seed:#x} iter={iter}: corrupted UTF-8 after boundary {boundary}: {e}")
        });

        // Scrollback respects 24_000-byte budget and resets back to live viewport.
        let sb_req = *rng.choose(&[10u16, 50, 200, 600]);
        let with_sb = out
            .screen(None, 0, rows, sb_req)
            .unwrap_or_else(|e| {
                panic!("seed={seed:#x} iter={iter}: screen with scrollback failed: {e}")
            })
            .unwrap_or_else(|| {
                panic!("seed={seed:#x} iter={iter}: expected screen with scrollback")
            });
        let sb_bytes: usize = with_sb.scrollback.iter().map(String::len).sum();
        assert!(
            sb_bytes <= 24_000,
            "seed={seed:#x} iter={iter}: scrollback exceeded 24000-byte budget: {sb_bytes}"
        );
        let live = out
            .screen(None, 0, rows, 0)
            .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: live screen failed: {e}"))
            .unwrap_or_else(|| panic!("seed={seed:#x} iter={iter}: expected live screen"));
        assert!(
            live.scrollback.is_empty(),
            "seed={seed:#x} iter={iter}: scrollback_lines=0 returned non-empty scrollback"
        );
        assert_eq!(
            live.lines, with_sb.lines,
            "seed={seed:#x} iter={iter}: scrollback read altered live viewport lines"
        );

        // Alternate screen hides scrollback.
        out.push(b"\x1b[?1049halt");
        let alt = out
            .screen(None, 0, rows, sb_req)
            .unwrap_or_else(|e| panic!("seed={seed:#x} iter={iter}: alt screen failed: {e}"))
            .unwrap_or_else(|| panic!("seed={seed:#x} iter={iter}: expected alt screen"));
        assert!(
            alt.alternate_screen && alt.scrollback.is_empty(),
            "seed={seed:#x} iter={iter}: alternate screen should suppress scrollback"
        );
    }
}

#[test]
fn chaos_response_cap_and_empty_operations() {
    let seed = BASE_SEED.wrapping_add(0x5000);
    let mut out = Output::new(24, 80, 128);

    // Empty push on fresh buffer.
    let empty_replies = out.push(&[]);
    assert!(
        empty_replies.is_empty(),
        "seed={seed:#x} iter=0: unexpected reply on empty push"
    );
    assert_eq!(out.end(), 0, "seed={seed:#x} iter=0: end should remain 0");
    let empty_page = out
        .stream_encoded(0, 16, crate::types::OutputEncoding::Base64)
        .unwrap();
    assert!(
        empty_page.data_base64.as_deref().unwrap_or("").is_empty(),
        "seed={seed:#x} iter=0: expected empty page"
    );
    assert!(
        !empty_page.has_more,
        "seed={seed:#x} iter=0: empty buffer must not have more"
    );

    // Flood with 40 terminal query sequences in one push; cap must hold at 16.
    let mut flood = Vec::new();
    for _ in 0..10 {
        flood.extend_from_slice(b"\x1b[6n\x1b[5n\x1b[c\x1b]10;?\x07");
    }
    let replies = out.push(&flood);
    assert_eq!(
        replies.len(),
        16,
        "seed={seed:#x} iter=1: expected response cap of 16, got {}",
        replies.len()
    );

    // Zero-limit stream read returns empty payload without advancing cursor.
    let zero_limit = out
        .stream_encoded(0, 0, crate::types::OutputEncoding::Base64)
        .unwrap();
    assert!(
        zero_limit.data_base64.as_deref().unwrap_or("").is_empty(),
        "seed={seed:#x} iter=2: limit=0 returned data"
    );
    assert_eq!(
        zero_limit.next_cursor, zero_limit.oldest_cursor,
        "seed={seed:#x} iter=2: limit=0 advanced cursor"
    );
    assert!(
        zero_limit.has_more,
        "seed={seed:#x} iter=2: expected has_more=true on non-empty buffer with limit=0"
    );

    // Zero-capacity Output never retains bytes but tracks monotonic end_cursor.
    let mut zero_cap = Output::new(4, 10, 0);
    zero_cap.push(b"abcdef");
    let s = zero_cap
        .stream_encoded(0, 10, crate::types::OutputEncoding::Base64)
        .unwrap();
    assert_eq!(
        s.oldest_cursor, 6,
        "seed={seed:#x} iter=3: zero-cap oldest_cursor mismatch"
    );
    assert_eq!(
        s.end_cursor, 6,
        "seed={seed:#x} iter=3: zero-cap end_cursor mismatch"
    );
    assert!(
        s.data_base64.as_deref().unwrap_or("").is_empty(),
        "seed={seed:#x} iter=3: zero-cap retained bytes"
    );
    assert!(
        s.gap.is_some(),
        "seed={seed:#x} iter=3: zero-cap missing gap"
    );
}

#[test]
fn stream_encoded_with_tail_flushes_incomplete_utf8_on_small_limit_without_stall() {
    let mut out = Output::new(4, 40, 1024);
    // 2-byte prefix of a 4-byte emoji (incomplete at stream end).
    out.push(&[0xF0, 0x9F]);
    let page = out
        .stream_encoded_with_tail(0, 1, crate::types::OutputEncoding::Text, false)
        .expect("read incomplete tail with limit=1");
    assert_eq!(page.text.as_deref(), Some("\u{FFFD}"));
    assert_eq!(page.next_cursor, 2);
    assert!(!page.has_more);
}

#[test]
fn stream_encoded_with_tail_bounds_lossy_utf8_expansion_without_losing_bytes() {
    let mut out = Output::new(4, 40, 4096);
    // 200 raw invalid bytes expand to 600 bytes of U+FFFD if decoded all at once.
    out.push(&[0xFFu8; 200]);
    let mut cursor = 0u64;
    let mut total_replacements = 0usize;
    let limit = 256usize;
    for _ in 0..10 {
        let page = out
            .stream_encoded_with_tail(cursor, limit, crate::types::OutputEncoding::Text, false)
            .expect("paginated lossy read");
        let text = page.text.as_deref().unwrap_or("");
        assert!(
            text.len() <= limit,
            "decoded text len {} exceeded limit {limit}",
            text.len()
        );
        assert!(
            page.next_cursor > cursor,
            "cursor stalled at {cursor} (has_more={})",
            page.has_more
        );
        total_replacements += text.chars().filter(|&c| c == '\u{FFFD}').count();
        cursor = page.next_cursor;
        if !page.has_more {
            break;
        }
    }
    assert_eq!(cursor, 200);
    assert_eq!(total_replacements, 200);
}
