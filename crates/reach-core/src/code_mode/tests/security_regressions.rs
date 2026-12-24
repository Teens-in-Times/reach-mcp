use super::super::*;
use super::harness::TestEnv;
use crate::ShellKind;
use crate::auth::Store;
use serde_json::Value as JsonValue;

#[tokio::test]
async fn recursion_exception_store_yield_and_dual_engine_security_regressions() {
    let engines = [crate::JsEngine::V8];
    assert!(!engines.is_empty());

    // Schema & catalog updates: engine-neutral runtime guide + new fields.
    let env0 = TestEnv::with_engine(engines[0]);
    let rw0 = env0.issue("schema-v072", &["*"]);
    let rw0_guide = crate::catalog::guide(&rw0, env0.dir.path(), ShellKind::Auto);
    assert!(
        !rw0_guide.contains("V8 worker") && !rw0_guide.contains("QuickJS"),
        "guide should be engine-neutral: {rw0_guide}"
    );
    let mut specs_with_term = env0.hand.code_mode.enabled_specs(&rw0, false);
    if !specs_with_term.iter().any(|s| s.op_name == "Terminals") {
        specs_with_term.push(crate::code_mode::ToolSpecEntry {
            js_name: "terminals".into(),
            op_name: "Terminals".into(),
            description: "List owned terminal sessions.".into(),
            read_only: true,
            cold: false,
            ts_signature: "proc_open(a?:any): Promise<ProcRec>".into(),
            full_ts_signature: "proc_open(a?:any): Promise<ProcRec>".into(),
            params: vec![],
        });
    }
    let exec_desc = render_tool_description("Exec", &specs_with_term, false);
    assert!(!exec_desc.contains("rel_path"), "{exec_desc}");
    assert!(!exec_desc.contains("mimeType"), "{exec_desc}");
    assert!(exec_desc.contains("type ShellRes="), "{exec_desc}");
    assert!(exec_desc.contains("type MutRes="), "{exec_desc}");
    assert!(exec_desc.contains("type FileEntry="), "{exec_desc}");
    assert!(exec_desc.contains("type ProcRec="), "{exec_desc}");

    // 1. Infinite recursion fails cleanly without crashing the host, and next cell still runs.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("rec", &["read", "write"]);
        let rec = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: "function f() { return f(); } f();".into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rec.status, CellStatus::Failed, "engine={engine:?} {rec:?}");

        let ok = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"text("after_recursion_ok");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(ok.status, CellStatus::Completed, "engine={engine:?} {ok:?}");
        assert!(ok.render().0.contains("after_recursion_ok"));
    }

    // 2. V8 exception formatting must never mutually recurse on adversarial error objects.
    {
        let env = TestEnv::with_engine(crate::JsEngine::V8);
        let p = env.issue("qjs-exc", &["read"]);
        let cases = [
            "const o = { toString() { throw o; } }; throw o;",
            "globalThis.String = 42; throw { toString() { return 'x'; } };",
            "globalThis.String = () => { throw new Error('str_boom'); }; throw { a: 1 };",
            "const e = new Error('msg'); Object.defineProperty(e, 'name', { get() { throw new Error('name_boom'); } }); Object.defineProperty(e, 'stack', { get() { throw new Error('stack_boom'); } }); throw e;",
        ];
        for (idx, code) in cases.iter().enumerate() {
            let res = env
                .hand
                .code_mode
                .execute(
                    Arc::new(env.hand.clone()),
                    p.clone(),
                    true,
                    ExecArgs {
                        code: (*code).into(),
                        yield_ms: Some(10_000),
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
            assert_eq!(res.status, CellStatus::Failed, "case {idx}: {res:?}");
            assert!(res.error.is_some(), "case {idx}: {res:?}");
        }
        let alive = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                true,
                ExecArgs {
                    code: r#"text("qjs_exc_survived");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(alive.status, CellStatus::Completed, "{alive:?}");
        assert!(alive.render().0.contains("qjs_exc_survived"));
    }

    // 3. store(k, undefined) OOM/tombstone fix, 64 deletes + fresh write, and yield_control() coalescing.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("store-yield", &["read", "write"]);

        // 3a. Delete 1000 non-existent keys then write "keep" -> "keep" persists.
        let c1 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 1000; i++) store("ghost_" + i, undefined);
                        store("keep", "yes");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c1.status, CellStatus::Completed, "engine={engine:?} {c1:?}");

        // 3b. Verify "keep" persisted, then populate 64 existing keys.
        let c2 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        text("keep=" + load("keep"));
                        store("keep", undefined);
                        for (let i = 0; i < 64; i++) store("k" + i, i);
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c2.status, CellStatus::Completed, "engine={engine:?} {c2:?}");
        assert!(
            c2.render().0.contains("keep=yes"),
            "engine={engine:?} {c2:?}"
        );

        // 3c. Delete all 64 existing keys then write "fresh" -> deletes applied before upserts.
        let c3 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 64; i++) store("k" + i, undefined);
                        store("fresh", 99);
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c3.status, CellStatus::Completed, "engine={engine:?} {c3:?}");

        let c4 = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"text(JSON.stringify({ fresh: load("fresh"), keys: store_keys() }));"#
                        .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(c4.status, CellStatus::Completed, "engine={engine:?} {c4:?}");
        let v4: JsonValue = match &c4.items[0] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(v4["fresh"], 99, "engine={engine:?} {v4}");
        assert_eq!(
            v4["keys"],
            serde_json::json!(["fresh"]),
            "engine={engine:?} {v4}"
        );

        // 3d. High-frequency yield_control() loop does not OOM and finishes cleanly.
        let cy = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        for (let i = 0; i < 50000; i++) yield_control();
                        text("yield_flood_ok");
                    "#
                    .into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        let mut final_cy = cy;
        let mut yield_rounds = 0usize;
        while final_cy.status == CellStatus::Yielded && yield_rounds < 32 {
            yield_rounds += 1;
            final_cy = env
                .hand
                .code_mode
                .wait(
                    &p,
                    WaitArgs {
                        id: Some(final_cy.cell_id),
                        wait_ms: Some(10_000),
                        max_output_tokens: None,
                        ..Default::default()
                    },
                )
                .await
                .unwrap();
        }
        assert_eq!(
            final_cy.status,
            CellStatus::Completed,
            "engine={engine:?} {final_cy:?}"
        );
        assert!(final_cy.render().0.contains("yield_flood_ok"));
    }

    // 4. Multi-credential isolation (same principal.id, distinct credential_id) + revoked store write.
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let cred_a = env.issue("shared-user", &["read", "write"]);
        let cred_b = env.issue("shared-user", &["read", "write"]);
        assert_eq!(cred_a.id, cred_b.id);
        assert_ne!(cred_a.credential_id, cred_b.credential_id);

        // cred_a writes to store(); cred_b must NOT see it.
        let sa = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"store("secret", "from_a");"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(sa.status, CellStatus::Completed, "engine={engine:?} {sa:?}");

        let sb = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_b.clone(),
                false,
                ExecArgs {
                    code: r#"text("seen=" + String(load("secret")));"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(sb.status, CellStatus::Completed, "engine={engine:?} {sb:?}");
        assert!(
            sb.render().0.contains("seen=undefined"),
            "engine={engine:?} {sb:?}"
        );

        // cred_a starts a yielded cell; cred_b must NOT be allowed to Wait on it.
        let yielded_a = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"await new Promise(r => setTimeout(r, 300)); text("a_done");"#.into(),
                    yield_ms: Some(50),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            yielded_a.status,
            CellStatus::Yielded,
            "engine={engine:?} {yielded_a:?}"
        );
        let cross_wait = env
            .hand
            .code_mode
            .cancel_cell(&cred_b, &yielded_a.cell_id)
            .await;
        assert!(
            cross_wait.is_err(),
            "engine={engine:?} cross-credential Wait must fail"
        );
        let _ = env
            .hand
            .code_mode
            .cancel_cell(&cred_a, &yielded_a.cell_id)
            .await;

        // Revoking credential mid-cell prevents store() writes from persisting via merge_store.
        let rev_cell = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"
                        await new Promise(r => setTimeout(r, 250));
                        store("secret", "mutated_after_revoke");
                        text("done");
                    "#
                    .into(),
                    yield_ms: Some(50),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(rev_cell.status, CellStatus::Yielded);
        {
            let mut st = Store::load(&env.auth_file).unwrap();
            st.credentials
                .get_mut(&cred_a.credential_id)
                .unwrap()
                .revoked = true;
            st.save(&env.auth_file).unwrap();
            env.hand.auth_cache.invalidate();
        }
        let _ = env
            .hand
            .code_mode
            .wait(
                &cred_a,
                WaitArgs {
                    id: Some(rev_cell.cell_id),
                    wait_ms: Some(2_000),
                    max_output_tokens: None,
                    ..Default::default()
                },
            )
            .await;
        // Re-enable credential to inspect its store bucket: "mutated_after_revoke" must NOT have persisted.
        {
            let mut st = Store::load(&env.auth_file).unwrap();
            st.credentials
                .get_mut(&cred_a.credential_id)
                .unwrap()
                .revoked = false;
            st.save(&env.auth_file).unwrap();
            env.hand.auth_cache.invalidate();
        }
        let check_rev = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                cred_a.clone(),
                false,
                ExecArgs {
                    code: r#"text("val=" + load("secret"));"#.into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(check_rev.status, CellStatus::Completed);
        assert!(
            check_rev.render().0.contains("val=from_a"),
            "engine={engine:?} revoked cell should not persist store writes: {check_rev:?}"
        );
    }

    // 5. Hanging await fails immediately + dual-engine parity (helpers.js, numeric delay, Symbol keys,
    //    uncatchable exit(), resolve_tool prototype pollution, text()/console.log() alignment).
    for engine in engines {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("parity2", &["read", "write"]);

        // 5a. Hanging top-level await fails immediately instead of waiting for the 10-minute cap.
        let t0 = std::time::Instant::now();
        let hung = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: "await new Promise(() => {});".into(),
                    yield_ms: Some(15_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            hung.status,
            CellStatus::Failed,
            "engine={engine:?} {hung:?}"
        );
        assert!(
            t0.elapsed() < std::time::Duration::from_secs(5),
            "engine={engine:?} hanging await took too long: {:?}",
            t0.elapsed()
        );

        // 5b. helpers.js guards, numeric-string setTimeout, Symbol store/load errors, text/console parity.
        let parity = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        let n = 0;
                        const abToctou = new ArrayBuffer({ valueOf() { return ++n === 1 ? 8 : 65 * 1024 * 1024; } });
                        const toctou = n === 1 && abToctou.byteLength === 8;

                        let strBypass = false;
                        try { new Uint8Array("67108865"); }
                        catch (e) { strBypass = e.name === "RangeError"; }

                        // Frozen array-like / iterable targets must not violate ES Proxy invariants.
                        const frozenLenArr = new Uint8Array(Object.freeze({ length: "2", 0: 10, 1: 20 }));
                        const frozenNullIter = new Uint8Array(Object.freeze({ [Symbol.iterator]: null, length: 1, 0: 7 }));
                        const frozenIter = new Uint8Array(Object.freeze({ [Symbol.iterator]() { return [3, 4].values(); } }));
                        const frozenTaOk =
                            frozenLenArr.length === 2 && frozenLenArr[0] === 10 && frozenLenArr[1] === 20 &&
                            frozenNullIter.length === 1 && frozenNullIter[0] === 7 &&
                            frozenIter.length === 2 && frozenIter[0] === 3 && frozenIter[1] === 4;

                        let badIterTypeErr = false;
                        try { new Uint8Array(Object.freeze({ [Symbol.iterator]: 123 })); }
                        catch (e) { badIterTypeErr = e.name === "TypeError"; }

                        let transferBlocked = true;
                        if (typeof ArrayBuffer.prototype.transfer === "function") {
                            transferBlocked = false;
                            try { new ArrayBuffer(8).transfer(65 * 1024 * 1024); }
                            catch (e) { transferBlocked = e.name === "RangeError"; }
                        }

                        let symStoreErr = false;
                        try { store(Symbol("k"), 1); } catch (_) { symStoreErr = true; }
                        let symLoadErr = false;
                        try { load(Symbol("k")); } catch (_) { symLoadErr = true; }

                        let numericDelayOk = false;
                        await new Promise(r => setTimeout(() => { numericDelayOk = true; r(); }, "15"));

                        const circ = { a: 1 };
                        circ.self = circ;
                        const undJson = { toJSON() { return undefined; } };
                        text(circ, Symbol("s"), undJson);
                        console.log(circ, Symbol("s"), undJson);

                        // Prototype pollution on Object.prototype must not break resolve_tool.
                        Object.defineProperty(Object.prototype, "code", {
                            configurable: true,
                            get() { throw new Error("proto_polluted"); }
                        });
                        let protoSafe = false;
                        try {
                            await tools.delete({ path: "missing-proto-test.txt" });
                        } catch (e) {
                            protoSafe = e.code === "not_found";
                        } finally {
                            delete Object.prototype.code;
                        }

                        text(JSON.stringify({
                            toctou,
                            strBypass,
                            frozenTaOk,
                            badIterTypeErr,
                            transferBlocked,
                            symStoreErr,
                            symLoadErr,
                            numericDelayOk,
                            protoSafe,
                        }));
                    "#
                    .into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            parity.status,
            CellStatus::Completed,
            "engine={engine:?} {parity:?}"
        );
        // text() and console.log() must format circular/Symbol/toJSON->undefined identically.
        assert_eq!(
            parity.items[0], parity.items[1],
            "engine={engine:?} {:?}",
            parity.items
        );
        let pv: JsonValue = match &parity.items[2] {
            OutputItem::Text { text } => serde_json::from_str(text).unwrap(),
            other => panic!("expected text, got {other:?}"),
        };
        assert_eq!(pv["toctou"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["strBypass"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["frozenTaOk"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["badIterTypeErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["transferBlocked"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["symStoreErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["symLoadErr"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["numericDelayOk"], true, "engine={engine:?} {pv}");
        assert_eq!(pv["protoSafe"], true, "engine={engine:?} {pv}");

        // 5c. exit() is uncatchable even inside try/catch.
        let exited = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                        text("before_exit");
                        try { exit(); } catch (e) { text("CAUGHT_EXIT"); }
                        text("after_exit");
                    "#
                    .into(),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            exited.status,
            CellStatus::Completed,
            "engine={engine:?} {exited:?}"
        );
        let rendered = exited.render().0;
        assert!(
            rendered.contains("before_exit"),
            "engine={engine:?} {rendered}"
        );
        assert!(
            !rendered.contains("CAUGHT_EXIT"),
            "engine={engine:?} {rendered}"
        );
        assert!(
            !rendered.contains("after_exit"),
            "engine={engine:?} {rendered}"
        );
    }
}

#[tokio::test]
async fn throwing_proxy_array_length_and_has_own_handled_safely() {
    for engine in [crate::JsEngine::V8] {
        let env = TestEnv::with_engine(engine);
        let p = env.issue("proxy-err", &["read"]);
        let res = env
            .hand
            .code_mode
            .execute(
                Arc::new(env.hand.clone()),
                p.clone(),
                false,
                ExecArgs {
                    code: r#"
                    const p1 = new Proxy([], {
                        get(t, k, r) {
                            if (k === "length") throw new Error("len boom");
                            return Reflect.get(t, k, r);
                        }
                    });
                    console.log(p1);
                    const p2 = new Proxy([1], {
                        getOwnPropertyDescriptor(t, k) {
                            if (k === "0") throw new Error("hasOwn boom");
                            return Reflect.getOwnPropertyDescriptor(t, k);
                        }
                    });
                    console.log(p2);
                    p1
                    "#
                    .into(),
                    yield_ms: Some(10_000),
                    ..Default::default()
                },
            )
            .await
            .unwrap();
        assert_eq!(
            res.status,
            CellStatus::Completed,
            "engine={engine:?} err={:?}",
            res.error
        );
    }
}

#[tokio::test]
async fn in_process_spawn_runtime_drop_cancels_spinning_isolate() {
    use crate::code_mode::common::RuntimeSpec;
    use crate::code_mode::runtime::spawn_runtime;
    use std::sync::atomic::{AtomicBool, Ordering};
    let terminated = Arc::new(AtomicBool::new(false));
    let yield_queued = Arc::new(AtomicBool::new(false));
    let (tx, _rx) = tokio::sync::mpsc::unbounded_channel();
    let spec = RuntimeSpec {
        source: "while (true) {}".to_string(),
        enabled_tools: Arc::new(Vec::new()),
        stored_values: std::collections::HashMap::new(),
        inputs: Vec::new(),
        tool_surface: crate::config::ToolSurface::Split,
    };
    {
        let mut fut = std::pin::pin!(spawn_runtime(
            spec,
            Arc::clone(&terminated),
            yield_queued,
            tx,
        ));
        let waker = std::task::Waker::noop();
        let mut cx = std::task::Context::from_waker(waker);
        let poll = fut.as_mut().poll(&mut cx);
        assert!(
            poll.is_pending(),
            "spawn_runtime should yield on first poll"
        );
        // Drop fut immediately before handle_rx resolves so SpawnCancelGuard fires.
    }
    assert!(
        terminated.load(Ordering::Acquire),
        "dropping spawn_runtime future must arm termination flag"
    );
}
