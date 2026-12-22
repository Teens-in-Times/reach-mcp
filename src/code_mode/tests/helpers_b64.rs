use super::super::*;
use super::harness::TestEnv;
use crate::catalog;

#[test]
fn pragma_removed_and_bom_stripped() {
    // Stage 2: `// @exec:` pragma is removed; it is treated as an ordinary JS comment.
    let p = parse_exec_source(
        "\u{feff}// @exec: {\"yield_time_ms\": 2500, \"max_output_tokens\": 512}\r\ntext('hi');",
        None,
        None,
    )
    .unwrap();
    assert_eq!(p.yield_time_ms, DEFAULT_YIELD_TIME_MS);
    assert_eq!(p.max_output_tokens, DEFAULT_MAX_OUTPUT_TOKENS);
    assert!(p.code.starts_with("// @exec:"));

    let p2 = parse_exec_source("text('hi');", Some(9000), Some(1024)).unwrap();
    assert_eq!(p2.yield_time_ms, 9000);
    assert_eq!(p2.max_output_tokens, 1024);

    assert!(parse_exec_source("   ", None, None).is_err());

    // Optional args rendered with `a?:` and nested Recover versions not collapsed to `any`.
    let specs = schema::build_specs(&catalog::tools());
    let recover = specs.iter().find(|s| s.js_name == "recover").unwrap();
    assert!(recover.cold);
    assert!(
        recover.ts_signature.starts_with("recover(a?:"),
        "{}",
        recover.ts_signature
    );
    assert!(
        recover.full_ts_signature.contains("restore?:boolean"),
        "{}",
        recover.full_ts_signature
    );
}

#[tokio::test]
async fn dual_engine_atob_btoa_rfc_and_security() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let ro = env.issue("b64-ro", &["read"]);
        let res = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                ro,
                true,
                ExecArgs {
                    code: r#"
                        const vectors = [
                            ["", ""],
                            ["f", "Zg=="],
                            ["fo", "Zm8="],
                            ["foo", "Zm9v"],
                            ["foob", "Zm9vYg=="],
                            ["fooba", "Zm9vYmE="],
                            ["foobar", "Zm9vYmFy"],
                        ];
                        for (const [plain, b64] of vectors) {
                            if (btoa(plain) !== b64) throw new Error(`btoa(${JSON.stringify(plain)}) failed`);
                            if (atob(b64) !== plain) throw new Error(`atob(${JSON.stringify(b64)}) failed`);
                        }

                        // ASCII whitespace (\t \n \f \r space) stripped; forgiving unpadded base64 allowed.
                        const wsOk =
                            atob(" \t\n\f\r Zm 9v \r\n Ym Fy \t ") === "foobar" &&
                            atob("Zg") === "f" &&
                            atob("Zm8") === "fo" &&
                            atob("Zh") === "f"; // lower 2 unused bits ignored

                        // Full binary 0..255 round-trip.
                        let allBytes = "";
                        for (let i = 0; i < 256; i++) allBytes += String.fromCharCode(i);
                        const roundTripped = atob(btoa(allBytes));
                        let binaryOk = roundTripped.length === 256;
                        for (let i = 0; binaryOk && i < 256; i++) {
                            if (roundTripped.charCodeAt(i) !== i) binaryOk = false;
                        }

                        // btoa(undefined) coerces to "undefined", while missing arg throws TypeError;
                        // atob(undefined) coerces to "undefined" (len 9 % 4 === 1) and throws.
                        const undefOk = btoa(undefined) === "dW5kZWZpbmVk";
                        let atobUndefThrew = false;
                        try { atob(undefined); } catch { atobUndefThrew = true; }
                        let missingArgOk = true;
                        for (const fn of [btoa, atob]) {
                            let threwType = false;
                            try { fn(); } catch (e) { threwType = e instanceof TypeError; }
                            if (!threwType) missingArgOk = false;
                        }

                        // Non-Latin1 in btoa and invalid inputs in atob must throw.
                        let invalidOk = atobUndefThrew;
                        for (const bad of ["中文", "😀", "\u0100"]) {
                            let threw = false;
                            try { btoa(bad); } catch { threw = true; }
                            if (!threw) invalidOk = false;
                        }
                        for (const bad of [
                            "a",
                            "a===",
                            "A===",
                            "====",
                            "AAAAA",
                            "ab=",
                            "Zg=",
                            "Zm8==",
                            "Zg==Zg==",
                            "Zm=8",
                            "Zg=a",
                            "Zg===",
                            "Zg!\x3d",
                            "Zg\x0b==",
                            "Zg\u00a0==",
                            "\ufeffZg==",
                            "中文",
                        ]) {
                            let threw = false;
                            try { atob(bad); } catch { threw = true; }
                            if (!threw) invalidOk = false;
                        }

                        // Oversized btoa input (> 16 MiB) throws RangeError.
                        let maxCapOk = false;
                        try {
                            btoa("a".repeat(16 * 1024 * 1024 + 1));
                        } catch (e) {
                            maxCapOk = e instanceof RangeError;
                        }

                        // Large payload round-trip (> 8192 bytes) exercises chunked flush/join paths.
                        let largeBytes = "";
                        for (let i = 0; i < 10000; i++) largeBytes += String.fromCharCode(i & 0xff);
                        const largeB64 = btoa(largeBytes);
                        const largeOut = atob(largeB64);
                        let largeChunkOk = largeOut.length === 10000;
                        for (let i = 0; largeChunkOk && i < 10000; i++) {
                            if (largeOut.charCodeAt(i) !== (i & 0xff)) largeChunkOk = false;
                        }

                        // Locked global properties.
                        const dBtoa = Object.getOwnPropertyDescriptor(globalThis, "btoa");
                        const dAtob = Object.getOwnPropertyDescriptor(globalThis, "atob");
                        const lockedOk =
                            dBtoa && !dBtoa.writable && !dBtoa.configurable &&
                            dAtob && !dAtob.writable && !dAtob.configurable;

                        // Byte decoding / TextDecoder integration (if TextDecoder exists in runtime).
                        const sample = atob("SGVsbG8=");
                        const bytes = Uint8Array.from(sample, (ch) => ch.charCodeAt(0));
                        const textDecoderOk =
                            typeof TextDecoder === "function"
                                ? new TextDecoder().decode(bytes) === "Hello"
                                : bytes.length === 5 && bytes[0] === 72 && bytes[4] === 111;

                        // Prototype pollution immunity.
                        const origCharCodeAt = String.prototype.charCodeAt;
                        const origJoin = Array.prototype.join;
                        const origPush = Array.prototype.push;
                        String.prototype.charCodeAt = () => 9999;
                        Array.prototype.join = () => "POLLUTED";
                        Array.prototype.push = () => -1;
                        Object.prototype[65] = 42;
                        Object.prototype[0] = "X";
                        Object.defineProperty(Array.prototype, 0, {
                            configurable: true,
                            set() { throw new Error("setter polluted"); },
                        });
                        let pollutionOk = false;
                        try {
                            const chunked = "abc".repeat(2000);
                            const chunkedB64 = btoa(chunked);
                            pollutionOk =
                                btoa("foobar") === "Zm9vYmFy" &&
                                atob("Zm9vYmFy") === "foobar" &&
                                atob(chunkedB64) === chunked;
                        } finally {
                            String.prototype.charCodeAt = origCharCodeAt;
                            Array.prototype.join = origJoin;
                            Array.prototype.push = origPush;
                            delete Object.prototype[65];
                            delete Object.prototype[0];
                            delete Array.prototype[0];
                        }

                        text(JSON.stringify({
                            wsOk,
                            binaryOk,
                            undefOk,
                            missingArgOk,
                            invalidOk,
                            maxCapOk,
                            largeChunkOk,
                            lockedOk,
                            textDecoderOk,
                            pollutionOk,
                        }));
                    "#
                    .into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(res.status, CellStatus::Completed, "{engine:?}: {res:?}");
        let v: serde_json::Value = match &res.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        for key in [
            "wsOk",
            "binaryOk",
            "undefOk",
            "missingArgOk",
            "invalidOk",
            "maxCapOk",
            "largeChunkOk",
            "lockedOk",
            "textDecoderOk",
            "pollutionOk",
        ] {
            assert_eq!(v[key], true, "{engine:?} {key} failed: {v}");
        }
    }
}

#[tokio::test]
async fn dual_engine_v110_inputs_alias_sandbox_tips_and_read_offset_path() {
    let engines = [
        #[cfg(feature = "js-quickjs")]
        crate::JsEngine::QuickJs,
        #[cfg(feature = "js-v8")]
        crate::JsEngine::V8,
    ];
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        std::fs::write(env.dir.path().join("short.txt"), "line1\nline2\n").unwrap();
        let ro = env.issue("v110-ro", &["read"]);

        // 1. Lowercase `inputs` alias matches `INPUTS`, fails on unknown key, and allows local shadowing.
        let alias_res = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                ro.clone(),
                true,
                ExecArgs {
                    code: r#"
                        let missingErr = "";
                        try { inputs.nope; } catch (e) { missingErr = e.message; }
                        const shadow = (() => { const inputs = "local"; return inputs; })();
                        const eofRead = await tools.read({ path: "short.txt", offset: 99 });
                        text(JSON.stringify({
                            same: inputs.hello === INPUTS.hello && inputs.hello === "world",
                            nonEnum: Object.getOwnPropertyDescriptor(globalThis, "inputs").enumerable === false,
                            missingErr,
                            shadow,
                            eofRead,
                        }));
                    "#
                    .into(),
                    inputs: vec![InputEntry {
                        key: "hello".into(),
                        value: "world".into(),
                    }].into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            alias_res.status,
            CellStatus::Completed,
            "{engine:?}: {alias_res:?}"
        );
        let v: serde_json::Value = match &alias_res.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v["same"], true, "{engine:?}: {v}");
        assert_eq!(v["nonEnum"], true, "{engine:?}: {v}");
        assert!(
            v["missingErr"]
                .as_str()
                .unwrap()
                .contains("Unknown INPUTS key"),
            "{engine:?}: {v}"
        );
        assert_eq!(v["shadow"], "local", "{engine:?}: {v}");
        let eof_read = &v["eofRead"];
        assert_eq!(eof_read["eof"], true, "{engine:?}: {eof_read}");
        assert_eq!(eof_read["text"], "", "{engine:?}: {eof_read}");
        assert_eq!(eof_read["total_lines"], 2, "{engine:?}: {eof_read}");
        assert!(
            eof_read.get("next_offset").is_none(),
            "{engine:?}: {eof_read}"
        );
        assert!(
            eof_read["sha256"].as_str().is_some_and(|s| !s.is_empty()),
            "{engine:?}: {eof_read}"
        );

        // 2. Buffer ReferenceError appends atob()/btoa() guidance.
        let buf_res = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                ro.clone(),
                true,
                ExecArgs {
                    code: "Buffer.from('aGVsbG8=', 'base64').toString('utf8');".into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(buf_res.status, CellStatus::Failed, "{engine:?}");
        let buf_err = buf_res.error.as_deref().unwrap_or("");
        assert!(
            buf_err.contains("atob()/btoa()") && buf_err.contains("Uint8Array"),
            "{engine:?}: expected Buffer tip, got: {buf_err}"
        );

        // 3. process ReferenceError appends tools.info() / tools.shell() guidance.
        let proc_res = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                ro,
                true,
                ExecArgs {
                    code: "process.execPath;".into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(proc_res.status, CellStatus::Failed, "{engine:?}");
        let proc_err = proc_res.error.as_deref().unwrap_or("");
        assert!(
            proc_err.contains("tools.info()") && proc_err.contains("tools.sh"),
            "{engine:?}: expected process tip, got: {proc_err}"
        );
    }
}
