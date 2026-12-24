//! Shared deterministic PRNG (`SplitMix64`) and structured input generators
//! for the `chaos_tests` suite. Pure `std`, zero external dependencies.

#![allow(dead_code)]

/// Deterministic 64-bit PRNG using `SplitMix64`.
#[derive(Debug, Clone)]
pub(super) struct Rng {
    state: u64,
    seed: u64,
}

impl Rng {
    pub(super) fn new(seed: u64) -> Self {
        Self { state: seed, seed }
    }

    pub(super) fn seed(&self) -> u64 {
        self.seed
    }

    pub(super) fn next_u64(&mut self) -> u64 {
        self.state = self.state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    pub(super) fn next_u32(&mut self) -> u32 {
        (self.next_u64() >> 32) as u32
    }

    pub(super) fn next_usize(&mut self, upper: usize) -> usize {
        assert!(upper > 0, "Rng::next_usize upper bound must be > 0");
        (self.next_u64() % (upper as u64)) as usize
    }

    pub(super) fn gen_range(&mut self, low: usize, high: usize) -> usize {
        assert!(low < high, "Rng::gen_range requires low < high");
        low + self.next_usize(high - low)
    }

    pub(super) fn gen_bool(&mut self, num: u32, den: u32) -> bool {
        assert!(den > 0 && num <= den);
        (self.next_u32() % den) < num
    }

    pub(super) fn choose<'a, T>(&mut self, slice: &'a [T]) -> &'a T {
        assert!(!slice.is_empty(), "Rng::choose requires non-empty slice");
        &slice[self.next_usize(slice.len())]
    }

    pub(super) fn shuffle<T>(&mut self, slice: &mut [T]) {
        for i in (1..slice.len()).rev() {
            let j = self.next_usize(i + 1);
            slice.swap(i, j);
        }
    }

    /// Generates a deterministic RFC-4122 v4-shaped UUID from the PRNG stream.
    pub(super) fn next_uuid(&mut self) -> uuid::Uuid {
        let mut b = [0u8; 16];
        b[..8].copy_from_slice(&self.next_u64().to_le_bytes());
        b[8..].copy_from_slice(&self.next_u64().to_le_bytes());
        b[6] = (b[6] & 0x0f) | 0x40;
        b[8] = (b[8] & 0x3f) | 0x80;
        uuid::Uuid::from_bytes(b)
    }

    pub(super) fn bytes(&mut self, len: usize) -> Vec<u8> {
        let mut out = Vec::with_capacity(len);
        let mut remaining = len;
        while remaining >= 8 {
            out.extend_from_slice(&self.next_u64().to_le_bytes());
            remaining -= 8;
        }
        if remaining > 0 {
            let tail = self.next_u64().to_le_bytes();
            out.extend_from_slice(&tail[..remaining]);
        }
        out
    }

    pub(super) fn ascii_ident(&mut self, min_len: usize, max_len: usize) -> String {
        const FIRST: &[u8] = b"abcdefghijklmnopqrstuvwxyz";
        const REST: &[u8] = b"abcdefghijklmnopqrstuvwxyz0123456789_";
        let len = self.gen_range(min_len.max(1), max_len.max(min_len.max(1) + 1));
        let mut s = String::with_capacity(len);
        s.push(*self.choose(FIRST) as char);
        for _ in 1..len {
            s.push(*self.choose(REST) as char);
        }
        s
    }

    /// Generates rich UTF-8 text mixing ASCII, Latin-1, CJK, Cyrillic,
    /// combining marks, emoji, and mixed line endings.
    pub(super) fn utf8_text(&mut self, min_chars: usize, max_chars: usize) -> String {
        const SAMPLE_CHARS: &[char] = &[
            'a', 'b', 'c', 'x', 'y', 'z', '0', '9', ' ', '\t', '_', '-', '/', '.', ':', ';', 'é',
            'ü', 'ñ', 'ß', '中', '文', '測', '試', '日', '本', '語', '한', '글', 'Ж', 'Я', 'λ',
            'π', '\u{0301}', '\u{0308}', '🚀', '🦀', '🔥', '🧪',
        ];
        let count = self.gen_range(min_chars, max_chars.max(min_chars + 1));
        let mut out = String::with_capacity(count * 2);
        for _ in 0..count {
            let roll = self.next_usize(20);
            match roll {
                0 => out.push('\n'),
                1 => out.push_str("\r\n"),
                _ => out.push(*self.choose(SAMPLE_CHARS)),
            }
        }
        out
    }

    /// Generates a deterministic multi-line document with controlled line-ending style.
    pub(super) fn multiline_text(
        &mut self,
        lines: usize,
        crlf: bool,
        trailing_newline: bool,
    ) -> String {
        let sep = if crlf { "\r\n" } else { "\n" };
        let mut parts = Vec::with_capacity(lines);
        for idx in 0..lines {
            let body = self.utf8_text(4, 24).replace(['\r', '\n'], "_");
            parts.push(format!("line_{idx:03}_{body}"));
        }
        let mut joined = parts.join(sep);
        if trailing_newline && !joined.is_empty() {
            joined.push_str(sep);
        }
        joined
    }

    /// Generates adversarial terminal/VT byte streams containing valid & split
    /// multi-byte UTF-8, ANSI CSI/OSC/DCS/ESC sequences, NULs, CR/CRLF,
    /// alternate screen toggles, out-of-bounds cursor moves, and wide CJK/combining chars.
    pub(super) fn ansi_stream(&mut self, approx_bytes: usize) -> Vec<u8> {
        const SEQUENCES: &[&[u8]] = &[
            b"\x1b[31mred\x1b[0m",
            b"\x1b[1;32;44mbold\x1b[m",
            b"\x1b[?1049h",
            b"\x1b[?1049l",
            b"\x1b[2J\x1b[H",
            b"\x1b[9999;9999H",
            b"\x1b[0;0H",
            b"\x1b[999A\x1b[999B\x1b[999C\x1b[999D",
            b"\x1b[K",
            b"\x1b[2K",
            b"\x1b]0;window title\x07",
            b"\x1b]2;st-terminated\x1b\\",
            b"\x1b]52;c;aGVsbG8=\x07",
            b"\x1bP1$r0m\x1b\\",
            b"\x1b[",
            b"\x1b]",
            b"\x1bP",
            b"\x1b[999999999999999;888888888888H",
            b"\x1b[38;2;255;128;64mrgb\x1b[0m",
            b"\r\n",
            b"\r",
            b"\n",
            b"\x00",
            b"\x08\x07\x0c\x0b",
            "中文宽字符".as_bytes(),
            "e\u{0301}a\u{0308}o\u{0302}".as_bytes(),
            "🚀🦀🧪".as_bytes(),
            &[0xff, 0xfe, 0x80, 0xc0, 0xe0, 0xf0],
        ];
        let mut out = Vec::with_capacity(approx_bytes + 64);
        while out.len() < approx_bytes {
            match self.next_usize(10) {
                0..=5 => out.extend_from_slice(self.choose(SEQUENCES)),
                6..=7 => {
                    let s = self.utf8_text(1, 16);
                    out.extend_from_slice(s.as_bytes());
                }
                8 => {
                    // Oversized CSI parameter burst
                    out.extend_from_slice(b"\x1b[");
                    let n = self.gen_range(8, 64);
                    for _ in 0..n {
                        out.push(b'0' + (self.next_usize(10) as u8));
                        if self.gen_bool(1, 4) {
                            out.push(b';');
                        }
                    }
                    if self.gen_bool(2, 3) {
                        out.push(b'm');
                    }
                }
                _ => {
                    // Raw random bytes (may include invalid UTF-8 / control bytes)
                    let n = self.gen_range(1, 12);
                    out.extend_from_slice(&self.bytes(n));
                }
            }
        }
        out
    }

    /// Generates a syntactically valid Rust module with `num_fns` distinct functions.
    pub(super) fn rust_fixture(&mut self, num_fns: usize) -> (String, Vec<String>) {
        let mut src = String::from("// generated rust fixture\n");
        let mut names = Vec::with_capacity(num_fns);
        for i in 0..num_fns {
            let name = format!("fn_{i}_{}", self.ascii_ident(3, 7));
            let val = self.next_u32() % 1000;
            src.push_str(&format!(
                "pub fn {name}(x: i64) -> i64 {{\n    x + {val}\n}}\n\n"
            ));
            names.push(name);
        }
        (src, names)
    }

    /// Generates a syntactically valid JavaScript module with `num_fns` distinct functions.
    pub(super) fn js_fixture(&mut self, num_fns: usize) -> (String, Vec<String>) {
        let mut src = String::from("// generated js fixture\n");
        let mut names = Vec::with_capacity(num_fns);
        for i in 0..num_fns {
            let name = format!("jsFn_{i}_{}", self.ascii_ident(3, 7));
            let val = self.next_u32() % 1000;
            src.push_str(&format!(
                "export function {name}(x) {{\n  return x + {val};\n}}\n\n"
            ));
            names.push(name);
        }
        (src, names)
    }

    /// Generates a syntactically valid Python module with `num_fns` distinct functions.
    pub(super) fn python_fixture(&mut self, num_fns: usize) -> (String, Vec<String>) {
        let mut src = String::from("# generated python fixture\n");
        let mut names = Vec::with_capacity(num_fns);
        for i in 0..num_fns {
            let name = format!("py_fn_{i}_{}", self.ascii_ident(3, 7));
            let val = self.next_u32() % 1000;
            src.push_str(&format!("def {name}(x):\n    return x + {val}\n\n"));
            names.push(name);
        }
        (src, names)
    }

    /// Generates adversarial path/query/header fragments for policy & HTTP fuzzing.
    pub(super) fn adversarial_path_fragment(&mut self) -> String {
        const FRAGMENTS: &[&str] = &[
            "..",
            "../..",
            "..\\..",
            "%2e%2e",
            "%2e%2e%2f",
            "%252e%252e%252f",
            "%2Fetc%2Fpasswd",
            "%00",
            "foo%00bar",
            "%ff%fe",
            "%zz",
            "a/../../b",
            ".reach-state",
            "auth.json",
            "tickets.json",
            "sub/./nested/../leaf",
            "   ",
            "",
        ];
        (*self.choose(FRAGMENTS)).to_string()
    }
}

#[test]
fn prng_is_deterministic_and_well_distributed() {
    let mut a = Rng::new(0xdead_beef_cafe_babe);
    let mut b = Rng::new(0xdead_beef_cafe_babe);
    for i in 0..256 {
        let va = a.next_u64();
        let vb = b.next_u64();
        assert_eq!(
            va, vb,
            "seed=0xdeadbeefcafebabe iter={i}: SplitMix64 diverged"
        );
    }
    assert_eq!(
        a.seed(),
        0xdead_beef_cafe_babe,
        "seed=0xdeadbeefcafebabe: seed() mismatch"
    );

    let mut buckets = [0usize; 8];
    for _ in 0..800 {
        buckets[a.next_usize(8)] += 1;
    }
    for (idx, &count) in buckets.iter().enumerate() {
        assert!(
            count > 50 && count < 160,
            "seed=0xdeadbeefcafebabe iter={idx}: bucket skewed: {count} / 800"
        );
    }

    let (rs, rs_names) = a.rust_fixture(4);
    assert_eq!(
        rs_names.len(),
        4,
        "seed=0xdeadbeefcafebabe: rust_fixture count"
    );
    for name in &rs_names {
        assert!(
            rs.contains(name),
            "seed=0xdeadbeefcafebabe: rust_fixture missing {name}"
        );
    }
    let (js, js_names) = a.js_fixture(3);
    assert_eq!(
        js_names.len(),
        3,
        "seed=0xdeadbeefcafebabe: js_fixture count"
    );
    for name in &js_names {
        assert!(
            js.contains(name),
            "seed=0xdeadbeefcafebabe: js_fixture missing {name}"
        );
    }
    let (py, py_names) = a.python_fixture(3);
    assert_eq!(
        py_names.len(),
        3,
        "seed=0xdeadbeefcafebabe: python_fixture count"
    );
    for name in &py_names {
        assert!(
            py.contains(name),
            "seed=0xdeadbeefcafebabe: python_fixture missing {name}"
        );
    }
    let ansi = a.ansi_stream(512);
    assert!(
        ansi.len() >= 512,
        "seed=0xdeadbeefcafebabe: ansi_stream len {}",
        ansi.len()
    );
}
