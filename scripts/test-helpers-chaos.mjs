import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const JS_DIR = path.resolve(__dirname, "..", "crates", "reach-core", "src", "code_mode", "js");
const MODULE_FILES = [
  "01_guards.js",
  "01_output.js",
  "02_inputs.js",
  "03_format.js",
  "03_format_ops.js",
  "03_tools_meta.js",
  "03_tools.js",
  "03_ergonomics.js",
  "04_media.js",
  "04_async.js",
  "05_base64.js",
  "05_buffer.js",
  "06_stdlib.js",
  "06_url_process.js",
];

const HELPER_SOURCE = MODULE_FILES.map((name) =>
  fs.readFileSync(path.join(JS_DIR, name), "utf8"),
).join("\n");

const MASK_64 = 0xffffffffffffffffn;

/**
 * Deterministic 64-bit SplitMix64 PRNG matching `src/chaos_tests/prng_tests.rs`.
 */
class SplitMix64 {
  constructor(seed) {
    this.seed = BigInt(seed) & MASK_64;
    this.state = this.seed;
  }

  nextU64() {
    this.state = (this.state + 0x9e3779b97f4a7c15n) & MASK_64;
    let z = this.state;
    z = ((z ^ (z >> 30n)) * 0xbf58476d1ce4e5b9n) & MASK_64;
    z = ((z ^ (z >> 27n)) * 0x94d049bb133111ebn) & MASK_64;
    return (z ^ (z >> 31n)) & MASK_64;
  }

  nextUint(upper) {
    assert.ok(upper > 0, `nextUint upper must be > 0, got ${upper}`);
    return Number(this.nextU64() % BigInt(upper));
  }

  nextRange(low, high) {
    assert.ok(low < high, `nextRange requires low < high (${low}, ${high})`);
    return low + this.nextUint(high - low);
  }

  nextBool(num = 1, den = 2) {
    return this.nextUint(den) < num;
  }

  choose(arr) {
    assert.ok(arr.length > 0, "choose requires non-empty array");
    return arr[this.nextUint(arr.length)];
  }

  bytes(len) {
    const buf = Buffer.allocUnsafe(len);
    let i = 0;
    while (i + 8 <= len) {
      buf.writeBigUInt64LE(this.nextU64(), i);
      i += 8;
    }
    if (i < len) {
      let tail = this.nextU64();
      while (i < len) {
        buf[i++] = Number(tail & 0xffn);
        tail >>= 8n;
      }
    }
    return buf;
  }

  ident(minLen = 3, maxLen = 10) {
    const first = "abcdefghijklmnopqrstuvwxyz";
    const rest = "abcdefghijklmnopqrstuvwxyz0123456789_";
    const len = this.nextRange(minLen, maxLen + 1);
    let s = first[this.nextUint(first.length)];
    for (let i = 1; i < len; i++) {
      s += rest[this.nextUint(rest.length)];
    }
    return s;
  }
}

function ctxMsg(seed, iter, extra = "") {
  const base = `[seed=0x${seed.toString(16)}, iter=${iter}]`;
  return extra ? `${base} ${extra}` : base;
}

function createSandbox({ tools = {}, allTools = [], platform } = {}) {
  const emittedText = [];
  const emittedImages = [];
  const emittedContent = [];

  const contextObj = {
    text(v) {
      emittedText.push(v);
      return v;
    },
    image(...args) {
      emittedImages.push(args);
      return args;
    },
    content(v) {
      emittedContent.push(v);
      return v;
    },
    tools,
    ALL_TOOLS: allTools,
    setTimeout,
  };
  if (platform !== undefined) contextObj.__reach_platform = platform;

  const context = vm.createContext(contextObj);
  const exports = vm.runInContext(HELPER_SOURCE, context, {
    filename: "helpers.js",
  });

  return { context, exports, emittedText, emittedImages, emittedContent };
}

function pollutePrototypes(context, { includeSet = true, includeString = true } = {}) {
  const script = `
    Object.prototype.pollutedProp = "PWNED";
    Object.prototype.hasOwnProperty = () => false;
    Object.prototype.toString = () => "POISONED_OBJ";
    Object.prototype.shell = () => "EVIL_SHELL";
    Object.prototype.write = () => "EVIL_WRITE";
    Array.prototype.push = function () { return -1; };
    Array.prototype.join = function () { return "POISONED_JOIN"; };
    Array.prototype.map = function () { return ["POISONED_MAP"]; };
    Array.prototype.filter = function () { return []; };
    ${
      includeSet
        ? `
    Set.prototype.has = () => false;
    Set.prototype.add = function () { return this; };
    `
        : ""
    }
    ${
      includeString
        ? `
    String.prototype.charCodeAt = () => 65;
    String.prototype.startsWith = () => false;
    String.prototype.endsWith = () => false;
    String.prototype.slice = () => "POISONED_SLICE";
    String.prototype.trim = () => "POISONED_TRIM";
    String.prototype.toLowerCase = () => "poisoned_lower";
    String.prototype.includes = () => false;
    `
        : ""
    }
  `;
  vm.runInContext(script, context);
}

function insertAsciiWhitespace(rng, b64) {
  const ws = [" ", "\t", "\n", "\r", "\f"];
  const parts = [];
  for (let i = 0; i < b64.length; i++) {
    if (rng.nextBool(1, 12)) {
      parts.push(rng.choose(ws));
    }
    parts.push(b64[i]);
  }
  if (rng.nextBool(1, 3)) {
    parts.push(rng.choose(ws));
  }
  return parts.join("");
}

test("chaos: btoa/atob round-trip vs Buffer under clean and polluted prototypes", () => {
  const seed = 0x51a7_b64c_0000_0001n;
  const rng = new SplitMix64(seed);
  const { context } = createSandbox();
  pollutePrototypes(context);

  const edgeSizes = [0, 1, 2, 3, 4, 5, 256, 4095, 4096, 4097, 8192, 65536];
  const latin1All = Buffer.from(Array.from({ length: 256 }, (_, i) => i));

  // Verify full 0..=255 byte alphabet first
  {
    const expectedB64 = latin1All.toString("base64");
    const input = latin1All.toString("latin1");
    context.__b64_in = input;
    const enc = vm.runInContext("btoa(__b64_in)", context);
    assert.equal(enc, expectedB64, ctxMsg(seed, -1, "all-256 btoa mismatch"));
    context.__b64_enc = enc;
    const dec = vm.runInContext("atob(__b64_enc)", context);
    assert.equal(dec, input, ctxMsg(seed, -1, "all-256 atob mismatch"));
  }

  for (let iter = 0; iter < 36; iter++) {
    let buf;
    if (iter < edgeSizes.length) {
      buf = rng.bytes(edgeSizes[iter]);
    } else if (iter % 5 === 0) {
      // Multi-byte UTF-8 encoded to Latin-1 byte string
      const unicodeSamples = ["hello", "中文", "日本語", "한글", "café", "λπ", "🚀🦀", "\x00\x7f"];
      let s = "";
      const count = rng.nextRange(1, 32);
      for (let j = 0; j < count; j++) s += rng.choose(unicodeSamples);
      buf = Buffer.from(s, "utf8");
    } else {
      buf = rng.bytes(rng.nextRange(0, 16384));
    }

    const expectedB64 = buf.toString("base64");
    const latin1 = buf.toString("latin1");

    context.__b64_in = latin1;
    const gotB64 = vm.runInContext("btoa(__b64_in)", context);
    assert.equal(
      gotB64,
      expectedB64,
      ctxMsg(seed, iter, `btoa mismatch for len=${buf.length}`),
    );

    const noisyB64 = iter % 2 === 0 ? insertAsciiWhitespace(rng, gotB64) : gotB64;
    context.__b64_enc = noisyB64;
    const gotLatin1 = vm.runInContext("atob(__b64_enc)", context);
    assert.equal(
      gotLatin1.length,
      latin1.length,
      ctxMsg(seed, iter, `atob length mismatch for len=${buf.length}`),
    );
    assert.equal(
      gotLatin1,
      latin1,
      ctxMsg(seed, iter, `atob payload mismatch for len=${buf.length}`),
    );
  }

  // Invalid inputs still rejected under prototype pollution
  const badBtoa = ["\u0100", "a\u01ff", "中文", "🚀"];
  for (let i = 0; i < badBtoa.length; i++) {
    context.__bad = badBtoa[i];
    assert.throws(
      () => vm.runInContext("btoa(__bad)", context),
      (err) => err.name === "RangeError" && /Latin1/i.test(err.message),
      ctxMsg(seed, i, "expected btoa RangeError for >0xFF char"),
    );
  }

  const badAtob = ["a", "a===", "ab=c", "ab!d", "abcde", "====", "a=b="];
  for (let i = 0; i < badAtob.length; i++) {
    context.__bad = badAtob[i];
    assert.throws(
      () => vm.runInContext("atob(__bad)", context),
      (err) => err.name === "RangeError" && /InvalidCharacterError/i.test(err.message),
      ctxMsg(seed, i, `expected atob RangeError for ${JSON.stringify(badAtob[i])}`),
    );
  }

  assert.throws(
    () => vm.runInContext("btoa()", context),
    (err) => err.name === "TypeError",
    ctxMsg(seed, 0, "expected btoa() with no args to throw TypeError"),
  );
  assert.throws(
    () => vm.runInContext("atob()", context),
    (err) => err.name === "TypeError",
    ctxMsg(seed, 0, "expected atob() with no args to throw TypeError"),
  );
});

test("chaos: INPUTS / inputs strict proxy and alias invariants under prototype pollution", () => {
  const seed = 0x1a90_7500_0000_0002n;
  const rng = new SplitMix64(seed);
  const ignoredKeys = new Set([
    "then",
    "toJSON",
    "valueOf",
    "toString",
    "constructor",
    "inspect",
    "$$typeof",
  ]);
  const trickyKeys = ["__proto__", "prototype", "hasOwnProperty", "pollutedProp", "中文鍵", "a.b-c"];

  for (let iter = 0; iter < 50; iter++) {
    const { context, exports } = createSandbox();
    const raw = vm.runInContext("Object.create(null)", context);
    const expected = new Map();

    const keyCount =
      iter === 0 ? 0 : iter === 1 ? 24 : rng.nextRange(1, 22);
    for (let k = 0; k < keyCount; k++) {
      let key;
      if (k === 0 && rng.nextBool(1, 2)) {
        key = rng.choose(trickyKeys);
      } else {
        key = `${rng.ident(2, 8)}_${k}`;
      }
      const val = rng.nextBool(1, 3) ? `v_${rng.ident(1, 12)}` : String(rng.nextUint(10_000));
      Object.defineProperty(raw, key, {
        value: val,
        enumerable: true,
        writable: true,
        configurable: true,
      });
      expected.set(key, val);
    }

    exports.installInputs(raw);
    pollutePrototypes(context);

    // Every own key matches on both INPUTS and inputs
    for (const [k, v] of expected.entries()) {
      context.__k = k;
      assert.equal(
        vm.runInContext("INPUTS[__k]", context),
        v,
        ctxMsg(seed, iter, `INPUTS[${JSON.stringify(k)}] mismatch`),
      );
      assert.equal(
        vm.runInContext("inputs[__k]", context),
        v,
        ctxMsg(seed, iter, `inputs[${JSON.stringify(k)}] mismatch`),
      );
    }

    // Missing random key throws ReferenceError listing available keys (or "(none)")
    const missingKey = `missing_${rng.ident(5, 10)}`;
    context.__mk = missingKey;
    assert.throws(
      () => vm.runInContext("INPUTS[__mk]", context),
      (err) => {
        if (err.name !== "ReferenceError") return false;
        if (!err.message.includes("Unknown INPUTS key")) return false;
        if (expected.size === 0) return err.message.includes("(none)");
        if (expected.size > 16) return err.message.includes("...");
        return true;
      },
      ctxMsg(seed, iter, `INPUTS[${missingKey}] should throw ReferenceError`),
    );
    assert.throws(
      () => vm.runInContext("inputs[__mk]", context),
      (err) => err.name === "ReferenceError" && err.message.includes("Unknown INPUTS key"),
      ctxMsg(seed, iter, `inputs[${missingKey}] should throw ReferenceError`),
    );

    // Ignored keys return undefined when absent
    for (const ig of ignoredKeys) {
      if (!expected.has(ig)) {
        context.__ig = ig;
        assert.equal(
          vm.runInContext("INPUTS[__ig]", context),
          undefined,
          ctxMsg(seed, iter, `INPUTS[${ig}] should be undefined`),
        );
      }
    }

    // Polluted prototype key is NOT leaked through proxy
    if (!expected.has("pollutedProp")) {
      assert.throws(
        () => vm.runInContext("INPUTS.pollutedProp", context),
        (err) => err.name === "ReferenceError",
        ctxMsg(seed, iter, "pollutedProp must not leak via INPUTS"),
      );
    }

    // Strict-mode writes/deletes fail
    if (expected.size > 0) {
      const [firstKey, firstVal] = expected.entries().next().value;
      context.__fk = firstKey;
      assert.throws(
        () => vm.runInContext('"use strict"; INPUTS[__fk] = "hacked";', context),
        (err) => err.name === "TypeError",
        ctxMsg(seed, iter, "strict write to INPUTS must throw TypeError"),
      );
      assert.throws(
        () => vm.runInContext('"use strict"; delete INPUTS[__fk];', context),
        (err) => err.name === "TypeError",
        ctxMsg(seed, iter, "strict delete on INPUTS must throw TypeError"),
      );
      assert.equal(
        vm.runInContext("INPUTS[__fk]", context),
        firstVal,
        ctxMsg(seed, iter, "INPUTS value mutated after failed write"),
      );
    }

    // `inputs` alias is non-enumerable and locally shadowable
    const desc = vm.runInContext('Object.getOwnPropertyDescriptor(globalThis, "inputs")', context);
    assert.equal(desc.enumerable, false, ctxMsg(seed, iter, "inputs must be non-enumerable"));
    assert.equal(
      vm.runInContext("(() => { const inputs = 999; return inputs; })()", context),
      999,
      ctxMsg(seed, iter, "inputs must be locally shadowable"),
    );
  }
});

test("chaos: wrapTools mutating guards, split vs unified surface, cd nesting, and prototype pollution", () => {
  const seed = 0x7001_5eed_0000_0003n;
  const rng = new SplitMix64(seed);
  const allReadTools = ["read", "glob", "grep", "info"];
  const allMutatingTools = ["write", "edit", "apply_patch", "delete", "rename", "shell", "proc_open"];
  const relSegments = ["sub", "./nested", "a//b", "pkg_1", "src", "."];

  for (let iter = 0; iter < 50; iter++) {
    const calls = [];
    const surface = rng.nextBool(1, 2) ? "unified" : "split";
    const isReadOnly = rng.nextBool(3, 4);

    // Choose a random subset of read tools
    const enabledRead = allReadTools.filter(() => rng.nextBool(2, 3));
    if (enabledRead.length === 0) enabledRead.push("read");

    const rawTools = {};
    const allToolsMeta = [];
    for (const name of enabledRead) {
      rawTools[name] = (payload) => {
        calls.push([name, payload]);
        return { ok: true, name, payload };
      };
      allToolsMeta.push({
        name,
        signature: `${name}(args)`,
        description: `Tool ${name}`,
        read_only: true,
      });
    }
    if (!isReadOnly) {
      rawTools.write = (payload) => {
        calls.push(["write", payload]);
        return { ok: true, name: "write", payload };
      };
      allToolsMeta.push({
        name: "write",
        signature: "write(args)",
        description: "Write file",
        read_only: false,
      });
    }

    const { context, exports } = createSandbox({ tools: rawTools, allTools: allToolsMeta });
    const mutatingSubset = allMutatingTools.filter(() => rng.nextBool(3, 4));
    exports.wrapTools(mutatingSubset, surface === "unified" ? "unified" : undefined);
    pollutePrototypes(context);

    // Verify mutating tool guards remain intact despite Set.prototype / Array.prototype pollution
    for (const m of allMutatingTools) {
      if (!isReadOnly && m === "write") continue;
      context.__m = m;
      assert.throws(
        () => vm.runInContext("tools[__m]", context),
        (err) => {
          if (err.name !== "TypeError") return false;
          if (mutatingSubset.includes(m)) {
            if (isReadOnly) {
              if (surface === "unified") {
                return (
                  err.message.includes("read-only cell under current scopes") &&
                  !err.message.includes("Explore") &&
                  !err.message.includes("use the Exec tool")
                );
              }
              return err.message.includes("read-only Explore cell");
            }
            return err.message.includes("not available under current scopes");
          }
          return err.message.includes(`Unknown tool tools.${m}.`);
        },
        ctxMsg(
          seed,
          iter,
          `unexpected guard error for tool=${m}, surface=${surface}, readOnly=${isReadOnly}`,
        ),
      );
    }

    // Strict-mode mutation on tools proxy fails
    assert.throws(
      () => vm.runInContext('"use strict"; tools.read = () => "hack";', context),
      (err) => err.name === "TypeError",
      ctxMsg(seed, iter, "tools proxy must reject set"),
    );
    assert.throws(
      () => vm.runInContext('"use strict"; delete tools.read;', context),
      (err) => err.name === "TypeError",
      ctxMsg(seed, iter, "tools proxy must reject delete"),
    );

    // Nested cd() path propagation (and inDir absence)
    assert.equal(vm.runInContext("typeof inDir", context), "undefined");
    if (enabledRead.includes("read")) {
      const base = rng.choose(["/repo", "C:\\work\\", "~/proj", "./rel"]);
      const hops = rng.nextRange(1, 4);
      let expr = `cd(${JSON.stringify(base)});`;
      for (let h = 0; h < hops; h++) {
        expr += `cd(${JSON.stringify(rng.choose(relSegments))});`;
      }
      expr += 'tools.read("file.txt")';
      vm.runInContext(expr, context);
      assert.equal(calls.length, 1, ctxMsg(seed, iter, "expected 1 read call"));
      const [calledName, calledPayload] = calls[0];
      assert.equal(calledName, "read", ctxMsg(seed, iter, "called tool mismatch"));
      assert.equal(calledPayload.path, "file.txt", ctxMsg(seed, iter, "path arg mismatch"));
      assert.equal(typeof calledPayload.cwd, "string", ctxMsg(seed, iter, "cwd must be string"));
      assert.ok(calledPayload.cwd.length > 0, ctxMsg(seed, iter, "cwd must be non-empty"));
      assert.ok(
        !calledPayload.cwd.includes("//") || calledPayload.cwd.startsWith("file://"),
        ctxMsg(seed, iter, `double slash not collapsed in cwd=${calledPayload.cwd}`),
      );
    }

    // Empty / invalid cd argument throws TypeError
    assert.throws(
      () => vm.runInContext('cd("")', context),
      (err) => err.name === "TypeError",
      ctxMsg(seed, iter, "cd('') must throw TypeError"),
    );
    assert.throws(
      () => vm.runInContext('cd(123)', context),
      (err) => err.name === "TypeError",
      ctxMsg(seed, iter, "cd(123) must throw TypeError"),
    );
  }
});

test("chaos: async helpers (as_settled, stream_settled, emitReturnValue) under randomized delays and rejections", async () => {
  const seed = 0xa57c_0000_0000_0004n;
  const rng = new SplitMix64(seed);

  for (let iter = 0; iter < 30; iter++) {
    const { context, exports, emittedText } = createSandbox();
    pollutePrototypes(context, { includeSet: false, includeString: false });

    const count = iter === 0 ? 0 : rng.nextRange(1, 14);
    const useMap = iter % 2 === 1;
    const specs = [];
    for (let i = 0; i < count; i++) {
      specs.push({
        key: useMap ? `k_${i}_${rng.ident(2, 5)}` : i,
        delayMs: rng.nextUint(6),
        reject: rng.nextBool(2, 5),
        value: rng.nextBool(1, 5) ? undefined : `v_${i}_${rng.nextUint(1000)}`,
        nonPromise: rng.nextBool(1, 6),
      });
    }

    context.__specs = specs;
    context.__useMap = useMap;

    const settled = await vm.runInContext(
      `(async () => {
        const make = (s) => {
          if (s.nonPromise) return s.value;
          if (s.delayMs === 0) {
            return s.reject ? Promise.reject(new Error(String(s.value))) : Promise.resolve(s.value);
          }
          return new Promise((resolve, reject) => {
            setTimeout(() => {
              if (s.reject) reject(new Error(String(s.value)));
              else resolve(s.value);
            }, s.delayMs);
          });
        };
        const input = __useMap
          ? new Map(__specs.map((s) => [s.key, make(s)]))
          : __specs.map(make);
        const out = [];
        for await (const r of as_settled(input)) {
          out[out.length] = {
            index: r.index,
            status: r.status,
            value: r.status === "fulfilled" ? r.value : undefined,
            reasonMsg: r.status === "rejected" ? String(r.reason && r.reason.message) : undefined,
          };
        }
        return out;
      })()`,
      context,
    );

    assert.equal(settled.length, count, ctxMsg(seed, iter, "settled count mismatch"));
    const byIndex = new Map();
    for (const item of settled) {
      assert.ok(
        !byIndex.has(item.index),
        ctxMsg(seed, iter, `duplicate settled index=${String(item.index)}`),
      );
      byIndex.set(item.index, item);
    }
    for (const s of specs) {
      const got = byIndex.get(s.key);
      assert.ok(got, ctxMsg(seed, iter, `missing settled index=${String(s.key)}`));
      if (s.reject && !s.nonPromise) {
        assert.equal(got.status, "rejected", ctxMsg(seed, iter, "expected rejected status"));
        assert.equal(got.reasonMsg, String(s.value), ctxMsg(seed, iter, "rejection message mismatch"));
      } else {
        assert.equal(got.status, "fulfilled", ctxMsg(seed, iter, "expected fulfilled status"));
        assert.equal(got.value, s.value, ctxMsg(seed, iter, "fulfilled value mismatch"));
      }
    }

    // stream_settled callback error propagation
    if (iter % 5 === 0) {
      await assert.rejects(
        () =>
          vm.runInContext(
            `stream_settled([Promise.resolve(1), Promise.resolve(2)], () => { throw new Error("cb_boom"); })`,
            context,
          ),
        (err) => err.message === "cb_boom",
        ctxMsg(seed, iter, "stream_settled must propagate callback error"),
      );
      await assert.rejects(
        () => vm.runInContext("stream_settled([], null)", context),
        (err) => err.name === "TypeError" && /callback/i.test(err.message),
        ctxMsg(seed, iter, "stream_settled must reject non-function callback"),
      );
    }

    // emitReturnValue respects explicit output guard
    if (iter % 3 === 0) {
      exports.emitReturnValue("auto_1");
      assert.deepEqual(emittedText, ["auto_1"], ctxMsg(seed, iter, "emitReturnValue should emit"));
      vm.runInContext('text("")', context);
      exports.emitReturnValue("suppressed");
      assert.deepEqual(
        emittedText,
        ["auto_1", ""],
        ctxMsg(seed, iter, "explicit empty text() must suppress emitReturnValue"),
      );
    }
  }
});

test("chaos: as_settled early break cleans up without throwing", async () => {
  const seed = 0xb4ea_0000_0000_0005n;
  const { context } = createSandbox();

  const count = await vm.runInContext(
    `(async () => {
      const promises = [
        Promise.resolve("first"),
        new Promise((r) => setTimeout(() => r("late1"), 10)),
        new Promise((_, rej) => setTimeout(() => rej(new Error("late_err")), 15)),
      ];
      let seen = 0;
      for await (const _item of as_settled(promises)) {
        seen++;
        break;
      }
      await new Promise((r) => setTimeout(r, 60));
      return seen;
    })()`,
    context,
  );
  assert.equal(count, 1, ctxMsg(seed, 0, "early break should yield exactly 1 item"));
});

// ===========================================================================
// Reach v2.0.0 Chaos Tests: Lean Layer 2 Formatter, decodeBase64Utf8,
// REMOVED_V1_HINTS, and tools.sh transparent alias under full prototype pollution
// ===========================================================================

function polluteAllPrototypesV2(context) {
  pollutePrototypes(context, { includeSet: true, includeString: true });
  const extra = `
    Object.prototype.text = "POISONED_TEXT";
    Object.prototype.diff = "POISONED_DIFF";
    Object.prototype.unchanged = true;
    Object.prototype.metadata_only = true;
    Object.prototype.mime_type = "POISONED_MIME";
    Object.prototype.entries = [{ name: "POISONED_ENTRY", directory: false }];
    Object.prototype.files = [{ path: "POISONED_FILE", outcome: "ok" }];
    Object.prototype.symbols = [{ kind: "fn", name: "POISONED_SYM", start_line: 1 }];
    Object.prototype.matches = [{ path: "POISONED_MATCH", line: 1, text: "PWNED" }];
    Object.prototype.stdout = "POISONED_STDOUT";
    Object.prototype.stderr = "POISONED_STDERR";
    Object.prototype.hint = "POISONED_HINT";
    Object.prototype.spill_key = "POISONED_SPILL";
    Object.prototype.data_base64 = "UFdORUQ=";
    Object.prototype.screen = { lines: ["POISONED_SCREEN"] };
    Object.prototype.stream = { text: "POISONED_STREAM" };
    Object.prototype.error = { message: "POISONED_ERR" };
    Object.prototype.exit_code = 99;
    Object.prototype.truncated = true;
    Object.prototype.data_omitted = true;
    Object.prototype.long_lines_truncated = true;
    Object.prototype.diff_truncated = true;
    Object.prototype.recovery_available = true;
    Object.prototype.pty = true;
    Object.prototype.resized = true;
    Object.prototype.eof_sent = true;
    Object.prototype.has_more = true;
    Object.prototype.path = "POISONED_PATH";
    Object.prototype.sha256 = "POISONED_SHA";
    Object.prototype.enclosing_symbol = "POISONED_ENCL";
    Object.prototype.snippet = "POISONED_SNIPPET";
    Object.prototype.file_hashes = { poisoned: "PWNED" };
    Object.prototype.status = "POISONED_STATUS";
    Object.prototype.outcome = "POISONED_OUTCOME";
    Object.prototype.id = "POISONED_ID";
    Object.prototype.state = "POISONED_STATE";
    Object.prototype.skipped = 999;
    Object.prototype.line_truncated = true;
    Object.prototype.source_task_id = "POISONED_TASK_ID";
    Object.prototype.matches_before = true;
    Object.prototype.matches_proposed = true;
    Object.prototype.server = "POISONED_SERVER";
    Object.prototype.poll = () => "EVIL_POLL";
    Object.prototype.read_many = () => "EVIL_READ_MANY";
    Object.prototype.sh = () => "EVIL_SH";
    Array.prototype.forEach = () => { throw new Error("EVIL_FOREACH"); };
    String.prototype.replace = () => "EVIL_REPLACE";
    String.prototype.split = () => ["EVIL_SPLIT"];
    String.prototype.indexOf = () => -1;
    Map.prototype.get = () => "POISONED_MAP_GET";
    Map.prototype.set = function () { return this; };
    Map.prototype.has = () => false;
    Map.prototype.delete = () => false;
    Map.prototype.entries = () => { throw new Error("EVIL_MAP_ENTRIES"); };
    Map.prototype.clear = () => { throw new Error("EVIL_MAP_CLEAR"); };
  `;
  vm.runInContext(extra, context);
}

// Allocate plain objects & arrays inside the VM realm so they genuinely inherit the
// poisoned VM Object.prototype / Array.prototype (host objects would bypass VM pollution).
const VM_REALM_OBJECTS = new WeakSet();

function toVmValue(context, val) {
  if (val === null || typeof val !== "object") return val;
  if (VM_REALM_OBJECTS.has(val)) return val;
  if (Array.isArray(val)) {
    const arr = vm.runInContext("[]", context);
    arr.length = val.length;
    for (let i = 0; i < val.length; i++) {
      if (Object.prototype.hasOwnProperty.call(val, i)) {
        arr[i] = toVmValue(context, val[i]);
      }
    }
    VM_REALM_OBJECTS.add(arr);
    return arr;
  }
  const obj = vm.runInContext("({})", context);
  for (const key of Object.keys(val)) {
    const desc = Object.getOwnPropertyDescriptor(val, key);
    Object.defineProperty(obj, key, {
      value: toVmValue(context, desc.value),
      enumerable: true,
      writable: true,
      configurable: true,
    });
  }
  VM_REALM_OBJECTS.add(obj);
  return obj;
}

function makeHoleyArray(context, items) {
  const arr = vm.runInContext("[]", context);
  for (let i = 0; i < items.length; i++) {
    if (items[i] !== undefined) {
      arr[i] = toVmValue(context, items[i]);
    }
  }
  arr.length = items.length + 1; // trailing hole
  VM_REALM_OBJECTS.add(arr);
  return arr;
}

function withOwnProto(obj, val) {
  Object.defineProperty(obj, "__proto__", {
    value: val,
    enumerable: true,
    writable: true,
    configurable: true,
  });
  return obj;
}

test("chaos: v2.0 Lean Layer 2 formatNativeToolResult under full prototype pollution and adversarial payloads", async () => {
  const seed = 0x2000_1ea0_0000_0006n;
  const rng = new SplitMix64(seed);

  const toolNames = [
    "shell",
    "read",
    "glob",
    "grep",
    "write",
    "edit",
    "apply_patch",
    "proc_open",
    "proc_read",
    "proc_send",
    "delete",
    "rename",
    "recover",
    "info",
  ];

  // 14 tools * 9 read variants = 126 iterations so every tool & all 9 read variants execute.
  for (let iter = 0; iter < toolNames.length * 9; iter++) {
    let nextPayload = {};
    const rawTools = {};
    for (const name of toolNames) {
      rawTools[name] = async () => toVmValue(context, nextPayload);
    }

    const { context, exports, emittedText } = createSandbox({ tools: rawTools });
    exports.wrapTools(["write", "edit", "delete", "rename", "shell", "proc_open", "proc_send"]);
    polluteAllPrototypesV2(context);

    const tool = toolNames[iter % toolNames.length];
    const invalidVal = () => rng.choose([null, undefined, 0, -1, 42, true, false, "", "ok"]);

    if (tool === "shell") {
      const errCtx = rng.nextBool(1, 2)
        ? makeHoleyArray(context, [
            { path: "src/a.rs", line: 12, sha256: "deadbeef", snippet: "12: boom();" },
            undefined,
            { path: invalidVal(), line: invalidVal(), snippet: invalidVal() },
          ])
        : invalidVal();
      nextPayload = withOwnProto(
        {
          exit_code: rng.choose([0, 1, null, undefined]),
          truncated: rng.nextBool(1, 2),
          spill_key: rng.choose(["_out_1", "", null, 123]),
          stdout: rng.choose(["hello\nworld", "", null, 42]),
          stderr: rng.choose(["err line", "", null]),
          error_context: errCtx,
          hint: rng.choose(["try again", "", 99]),
          error: rng.nextBool(1, 2) ? { message: "boom" } : invalidVal(),
        },
        { polluted: true },
      );
    } else if (tool === "read") {
      const variant = Math.floor(iter / toolNames.length) % 9;
      if (variant === 0) {
        nextPayload = withOwnProto(
          {
            path: "a.rs",
            sha256: "0123456789abcdef",
            text: "1: fn main() {}\n",
            next_offset: rng.choose([10, undefined, "bad"]),
            long_lines_truncated: rng.nextBool(1, 2),
          },
          "proto_val",
        );
      } else if (variant === 1) {
        nextPayload = { path: "b.rs", sha256: "abcdef", diff: "@@ -1 +1 @@\n-a\n+b" };
      } else if (variant === 2) {
        nextPayload = { path: "c.rs", sha256: "abcdef", unchanged: true };
      } else if (variant === 3) {
        nextPayload = {
          path: "d.txt",
          metadata_only: true,
          sha256: "1234",
          bytes: 128,
          total_lines: 4,
          encoding: "utf-8",
          line_endings: "lf",
        };
      } else if (variant === 4) {
        nextPayload = {
          path: "img.png",
          mime_type: "image/png",
          width: 64,
          height: 32,
          bytes: 512,
          sha256: "beef",
          data_omitted: rng.nextBool(1, 2),
        };
      } else if (variant === 5) {
        nextPayload = {
          path: "dir",
          entries: makeHoleyArray(context, [
            { name: "sub", directory: true },
            undefined,
            { name: "f.txt", directory: false, bytes: 10 },
          ]),
          truncated: rng.nextBool(1, 2),
        };
      } else if (variant === 6) {
        nextPayload = {
          path: "src",
          files: makeHoleyArray(context, [
            {
              path: "src/lib.rs",
              language: "rust",
              symbols: makeHoleyArray(context, [
                { kind: "fn", name: "f", start_line: 1, end_line: 5, depth: 2, signature: "fn f()" },
                undefined,
              ]),
            },
            undefined,
          ]),
          remaining_files: makeHoleyArray(context, ["src/more.rs", undefined]),
          truncated: true,
        };
      } else if (variant === 7) {
        nextPayload = {
          path: "out.rs",
          sha256: "1122",
          symbols: makeHoleyArray(context, [
            { kind: "struct", name: "S", start_line: 2, end_line: 2, depth: 99 },
            undefined,
          ]),
        };
      } else {
        // Empty object must NOT pick up Object.prototype.text/diff/unchanged/etc.
        nextPayload = {};
      }
    } else if (tool === "grep") {
      nextPayload = withOwnProto(
        {
          matches: makeHoleyArray(context, [
            { path: "a.rs", line: 3, text: "hit", enclosing_symbol: "fn x", line_truncated: rng.nextBool(1, 2) },
            { path: "b.rs", line: 7, snippet: "7: snip", line_truncated: rng.nextBool(1, 2) },
            { path: "c.rs" },
            undefined,
          ]),
          file_hashes: withOwnProto({ "a.rs": "deadbeef" }, "ignored"),
          truncated: rng.nextBool(1, 2),
          skipped: rng.choose([0, 3]),
        },
        null,
      );
    } else if (
      tool === "write" ||
      tool === "edit" ||
      tool === "apply_patch" ||
      tool === "delete" ||
      tool === "rename"
    ) {
      nextPayload = withOwnProto(
        {
          status: rng.choose(["completed", "failed"]),
          outcome: rng.choose(["modified", "created", undefined]),
          sha256: "cafebabe",
          recovery_available: rng.nextBool(1, 2),
          files: makeHoleyArray(context, [
            {
              path: "x.rs",
              outcome: "modified",
              matched_by: "dedent",
              sha256: "1234",
              diff: "@@ -1 +1 @@",
              diff_truncated: rng.nextBool(1, 2),
              error: rng.nextBool(1, 2) ? { message: "file err" } : undefined,
            },
            undefined,
          ]),
          error: rng.nextBool(1, 2) ? { message: "batch err" } : undefined,
        },
        {},
      );
    } else if (tool === "proc_open" || tool === "proc_read" || tool === "proc_send") {
      nextPayload = withOwnProto(
        {
          id: "p_test",
          state: rng.choose(["running", "exited"]),
          pty: rng.nextBool(1, 2),
          rows: 24,
          cols: 80,
          pid: 1234,
          delivery: "sent",
          resized: rng.nextBool(1, 2),
          eof_sent: rng.nextBool(1, 2),
          exit_code: rng.choose([0, 1, null]),
          screen: rng.nextBool(1, 2)
            ? {
                scrollback: makeHoleyArray(context, ["sb1", undefined]),
                lines: makeHoleyArray(context, ["line1", "   ", undefined]),
              }
            : undefined,
          stream: rng.nextBool(1, 2)
            ? {
                text: rng.nextBool(1, 2) ? "plain out" : undefined,
                data_base64: rng.choose([
                  Buffer.from("utf8 中文🚀", "utf8").toString("base64"),
                  "!!!MALFORMED_B64!!!",
                  "",
                ]),
                next_cursor: 10,
                end_cursor: 20,
                gap: rng.nextBool(1, 2) ? { from: 0, to: 5 } : undefined,
                has_more: rng.nextBool(1, 2),
              }
            : undefined,
          error: rng.nextBool(1, 3) ? { message: "proc err" } : undefined,
        },
        "proto",
      );
    } else if (tool === "glob") {
      nextPayload = withOwnProto(
        {
          root: ".",
          matches: makeHoleyArray(context, [{ path: "src/a.rs" }, { path: "src/b.rs" }, undefined]),
          truncated: rng.nextBool(1, 2),
          skipped: rng.choose([0, 2]),
          spill_key: rng.choose(["_g_1", undefined]),
        },
        1,
      );
    } else if (tool === "recover") {
      nextPayload = rng.nextBool(1, 2)
        ? withOwnProto(
            {
              source_task_id: "00000000-0000-0000-0000-000000000001",
              files: makeHoleyArray(context, [
                { path: "a.rs", matches_before: true, matches_proposed: false },
                undefined,
              ]),
            },
            1,
          )
        : withOwnProto(
            {
              status: "completed",
              outcome: "restored",
              sha256: "cafebabe",
              spill_key: rng.choose(["_r_1", undefined]),
            },
            1,
          );
    } else {
      // info
      nextPayload = withOwnProto(
        {
          server: "reach-mcp",
          version: "2.0.0",
          os: "linux",
          shell: "bash",
          default_cwd: "/repo",
          principal: "alice",
          scopes: makeHoleyArray(context, ["read", undefined]),
          path_mode: "deny",
          roots: makeHoleyArray(context, ["/repo", undefined]),
          prompt_mode: "code",
          tool_surface: "split",
          js_engine: "v8",
          pty: true,
          terminal_backend: { implementation: "portable-pty", available: true },
        },
        1,
      );
    }

    const res = await context.tools[tool]({});
    assert.equal(
      Object.getOwnPropertySymbols(res).length,
      0,
      ctxMsg(seed, iter, `lean formatter must not leak symbol on ${tool}`),
    );

    // Passing through `emitReturnValue([res])` BEFORE explicit `text()` must succeed with zero poison.
    const countBeforeReturn = emittedText.length;
    exports.emitReturnValue([res]);
    assert.ok(
      emittedText.length > countBeforeReturn,
      ctxMsg(seed, iter, `emitReturnValue([${tool}]) did not emit output`),
    );
    const emittedRet = emittedText[emittedText.length - 1];
    assert.equal(typeof emittedRet, "string", ctxMsg(seed, iter, `emitReturnValue([${tool}]) non-string`));
    for (const poison of ["PWNED", "POISONED_", "EVIL_"]) {
      assert.ok(
        !emittedRet.includes(poison),
        ctxMsg(seed, iter, `prototype poison ${poison} leaked in emitReturnValue(${tool}): ${emittedRet}`),
      );
    }

    // Lean formatter call via text() must not throw or leak poisoned prototype values.
    const prevLen = emittedText.length;
    context.text(res);
    const formatted = emittedText.length > prevLen ? emittedText.pop() : undefined;
    const isFallbackOnly =
      tool === "read" && Math.floor(iter / toolNames.length) % 9 === 8;
    if (!isFallbackOnly) {
      assert.equal(
        typeof formatted,
        "string",
        ctxMsg(seed, iter, `dedicated lean formatter for ${tool} returned ${typeof formatted}`),
      );
      if (tool === "grep" && nextPayload.truncated === true) {
        // Regression check for grep shown-count off-by-one when file_hashes is present
        // (holey matches array has 3 valid objects + 2 holes; holes are skipped and hashes line is NOT counted).
        assert.ok(
          formatted.includes("truncated; 3 shown") && !formatted.includes("truncated; 4 shown"),
          ctxMsg(seed, iter, `grep truncated count off-by-one: ${formatted}`),
        );
      }
      if ((tool === "grep" || tool === "glob") && nextPayload.skipped > 0) {
        assert.ok(
          formatted.includes(`skipped=${nextPayload.skipped}`),
          ctxMsg(seed, iter, `${tool} missing skipped=${nextPayload.skipped}: ${formatted}`),
        );
      }
      if (typeof nextPayload.spill_key === "string" && nextPayload.spill_key.length > 0) {
        assert.ok(
          formatted.includes(`load("${nextPayload.spill_key}")`),
          ctxMsg(seed, iter, `${tool} missing load() spill hint: ${formatted}`),
        );
      }
    } else if (tool === "read" && Math.floor(iter / toolNames.length) % 9 === 8) {
      // Empty VM object must NOT trigger any poisoned Object.prototype.* read branch.
      assert.equal(
        formatted,
        "{}",
        ctxMsg(seed, iter, `empty VM read payload leaked poisoned Object.prototype branch: ${formatted}`),
      );
    }
    if (formatted !== undefined) {
      assert.equal(typeof formatted, "string", ctxMsg(seed, iter, `non-string lean output on ${tool}`));
      for (const poison of ["PWNED", "POISONED_", "EVIL_"]) {
        assert.ok(
          !formatted.includes(poison),
          ctxMsg(seed, iter, `prototype poison ${poison} leaked in ${tool} lean output: ${formatted}`),
        );
      }
    }

    context.text(res);
    const emitted = emittedText[emittedText.length - 1];
    assert.equal(typeof emitted, "string", ctxMsg(seed, iter, `text(${tool}) did not emit string`));
    for (const poison of ["PWNED", "POISONED_", "EVIL_"]) {
      assert.ok(
        !emitted.includes(poison),
        ctxMsg(seed, iter, `prototype poison ${poison} leaked in text(${tool}): ${emitted}`),
      );
    }
  }
});

test("chaos: v2.0 decodeBase64Utf8 UTF-8 edges, malformed sequences, and oversized RangeError degradation", async () => {
  const seed = 0x2000_b648_0000_0007n;
  const rng = new SplitMix64(seed);

  let currentB64 = "";
  const { context, exports, emittedText } = createSandbox({
    tools: {
      async proc_read() {
        return {
          id: "p_dec",
          state: "running",
          stream: { data_base64: currentB64, next_cursor: 1, end_cursor: 1 },
        };
      },
    },
  });
  exports.wrapTools([]);
  polluteAllPrototypesV2(context);

  async function decodeViaLean(b64) {
    currentB64 = b64;
    const r = await context.tools.proc_read({ id: "p_dec" });
    assert.equal(Object.getOwnPropertySymbols(r).length, 0);
    const prevLen = emittedText.length;
    context.text(r);
    const out = emittedText.length > prevLen ? emittedText.pop() : "";
    const nl = out.indexOf("\n");
    return nl === -1 ? "" : out.slice(nl + 1);
  }

  // 1. Valid 1/2/3/4-byte UTF-8 including chunk boundary (>4096 chars) & supplementary plane boundaries.
  const validCases = [
    "ASCII_only_0123456789!@#",
    "café ümlaut ñ ß ЖЯ λπ",
    "中文测试日本語한글",
    "🚀🦀🧪🔥\u{10000}\u{10FFFF}",
    "混合🚀中文abc".repeat(800), // > 4096 chars to exercise chunked flushing
  ];
  for (let i = 0; i < validCases.length; i++) {
    const s = validCases[i];
    const b64 = Buffer.from(s, "utf8").toString("base64");
    const got = await decodeViaLean(b64);
    assert.equal(got, s, ctxMsg(seed, i, "valid UTF-8 base64 decode mismatch"));
  }

  // 2. Randomized valid UTF-8 strings (50 iterations).
  const pool = ["a", "Z", "\n", "é", "Ж", "中", "文", "🚀", "🦀", "\u{10000}"];
  for (let iter = 0; iter < 50; iter++) {
    const len = rng.nextRange(1, 200);
    let s = "";
    for (let j = 0; j < len; j++) s += rng.choose(pool);
    const got = await decodeViaLean(Buffer.from(s, "utf8").toString("base64"));
    assert.equal(got, s, ctxMsg(seed, iter, "randomized UTF-8 decode mismatch"));
  }

  // 3. Adversarial byte sequences: truncated multi-byte, overlong encodings, UTF-16 surrogates, >U+10FFFF.
  const invalidByteCases = [
    ["truncated 2-byte", [0xc2]],
    ["truncated 3-byte (1)", [0xe4]],
    ["truncated 3-byte (2)", [0xe4, 0xb8]],
    ["truncated 4-byte (3)", [0xf0, 0x9f, 0x98]],
    ["lone continuation", [0x80, 0xbf]],
    ["overlong 2-byte '/'", [0xc0, 0xaf]],
    ["overlong 2-byte NUL", [0xc0, 0x80]],
    ["overlong 3-byte '/'", [0xe0, 0x80, 0xaf]],
    ["overlong 2-byte U+007F", [0xc1, 0xbf]],
    ["overlong 3-byte U+07FF", [0xe0, 0x9f, 0xbf]],
    ["overlong 4-byte '/'", [0xf0, 0x80, 0x80, 0xaf]],
    ["overlong 4-byte U+FFFF", [0xf0, 0x8f, 0xbf, 0xbf]],
    ["surrogate U+D800", [0xed, 0xa0, 0x80]],
    ["surrogate U+DFFF", [0xed, 0xbf, 0xbf]],
    ["out of range >U+10FFFF", [0xf4, 0x90, 0x80, 0x80]],
    ["invalid lead 0xFE 0xFF", [0xfe, 0xff]],
    ["valid lead followed by ASCII", [0xc2, 0x41]],
  ];
  for (let i = 0; i < invalidByteCases.length; i++) {
    const [label, bytes] = invalidByteCases[i];
    const wrapped = Buffer.from([0x41, ...bytes, 0x42]); // 'A' + bad + 'B'
    const got = await decodeViaLean(wrapped.toString("base64"));
    assert.ok(
      got.startsWith("A") && got.endsWith("B") && got.includes("\uFFFD"),
      ctxMsg(seed, i, `${label} should emit U+FFFD without throwing, got ${JSON.stringify(got)}`),
    );
  }

  // 4. Malformed base64 falls back to raw input without throwing.
  const malformedB64 = ["!!!", "abcde", "a===", "ab=c", "中文base64"];
  for (let i = 0; i < malformedB64.length; i++) {
    const bad = malformedB64[i];
    const got = await decodeViaLean(bad);
    assert.equal(got, bad, ctxMsg(seed, i, "malformed base64 should gracefully return raw input"));
  }

  // 5. Oversized base64 exceeding MAX_B64_CHARS (22_369_624) and MAX_AB_BYTES (64 MiB) degrade gracefully.
  for (const [idx, size] of [
    [0, 22_369_625],
    [1, 64 * 1024 * 1024 + 1],
  ]) {
    const oversized = "A".repeat(size);
    const degraded = await decodeViaLean(oversized);
    assert.equal(
      degraded,
      "[stream too large to decode]",
      ctxMsg(seed, idx, `oversized base64 (len=${size}) must degrade gracefully`),
    );
  }
});

test("chaos: v2.0 all 11 REMOVED_V1_HINTS and tools.sh transparent alias under full prototype pollution", async () => {
  const seed = 0x2000_5100_0000_0008n;
  const rng = new SplitMix64(seed);

  const removedV1 = [
    "read_many",
    "poll",
    "tasks",
    "cancel",
    "input",
    "terminal_open",
    "terminal_read",
    "terminal_input",
    "terminal_resize",
    "terminal_close",
    "terminals",
  ];

  const shellCalls = [];
  const { context, exports } = createSandbox({
    tools: {
      shell(payload) {
        shellCalls.push(payload);
        return { exit_code: 0, stdout: "ok" };
      },
      read(payload) {
        return { path: payload.path, text: "hi" };
      },
    },
    allTools: [
      { name: "shell", signature: "shell(args)", description: "Run shell", read_only: false },
      { name: "read", signature: "read(args)", description: "Read file", read_only: true },
    ],
  });
  exports.wrapTools(["shell"]);
  polluteAllPrototypesV2(context);

  // 1. All 11 REMOVED_V1_HINTS in lowercase, UPPERCASE, and randomized MiXeD case throw TypeError with v2.0 hint.
  for (let iter = 0; iter < removedV1.length * 3; iter++) {
    const base = removedV1[iter % removedV1.length];
    let variant = base;
    if (iter >= removedV1.length && iter < removedV1.length * 2) {
      variant = base.toUpperCase();
    } else if (iter >= removedV1.length * 2) {
      variant = [...base].map((ch) => (rng.nextBool(1, 2) ? ch.toUpperCase() : ch)).join("");
    }
    context.__v1 = variant;
    assert.throws(
      () => vm.runInContext("tools[__v1]", context),
      (err) => err.name === "TypeError" && err.message.includes("removed in v2.0"),
      ctxMsg(seed, iter, `REMOVED_V1_HINTS[${variant}] must throw v2.0 migration TypeError`),
    );
  }

  // `tools.read(string[])` also throws v2.0 migration TypeError under prototype pollution.
  assert.throws(
    () => vm.runInContext('tools.read(["a.rs", "b.rs"])', context),
    (err) => err.name === "TypeError" && err.message.includes("removed in v2.0"),
    ctxMsg(seed, 0, "tools.read(string[]) must throw v2.0 migration TypeError"),
  );

  // 2. `tools.sh` (root + under `cd(...)` + per-call `cwd`) transparently routes to `tools.shell`.
  await vm.runInContext('tools.sh("echo root")', context);
  await vm.runInContext('tools.sh(["echo", "argv"])', context);
  await vm.runInContext('cd("/repo"); tools.sh("echo indir")', context);
  await vm.runInContext('cd("./sub"); tools.sh({ command: "echo nested" })', context);
  await vm.runInContext('cd("/repo"); tools.sh({ command: "echo rel", cwd: "pkg" })', context);

  assert.deepEqual(
    JSON.parse(JSON.stringify(shellCalls)),
    [
      { command: "echo root" },
      { argv: ["echo", "argv"] },
      { command: "echo indir", cwd: "/repo" },
      { command: "echo nested", cwd: "/repo/sub" },
      { command: "echo rel", cwd: "/repo/pkg" },
    ],
    ctxMsg(seed, 0, "tools.sh / cd() routing mismatch under prototype pollution"),
  );
});

test("chaos: sparse array Array.prototype[1] pollution does not leak in info/grep/glob/recover", async () => {
  const { context, exports, emittedText } = createSandbox({
    tools: {
      info() {
        const scopes = ["read", , "write"];
        const roots = ["/repo", , "/tmp"];
        return { server: "reach-mcp", scopes, roots };
      },
      grep() {
        const matches = [{ path: "a.rs", line: 1, text: "hi" }, , null, "bad"];
        return { matches, truncated: true };
      },
    },
    allTools: [
      { name: "info", signature: "info()", description: "Info", read_only: true },
      { name: "grep", signature: "grep(args)", description: "Grep", read_only: true },
    ],
  });
  exports.wrapTools([]);
  vm.runInContext('Array.prototype[1] = "POISONED_IDX_1";', context);

  const infoRes = await vm.runInContext("tools.info()", context);
  assert.equal(Object.getOwnPropertySymbols(infoRes).length, 0);
  context.text(infoRes);
  const infoText = emittedText.pop();
  assert.equal(infoText.includes("POISONED_IDX_1"), false, "info must not leak Array.prototype[1]");
  assert.equal(infoText.includes("scopes=[read, write]"), true);
  assert.equal(infoText.includes("roots=[/repo, /tmp]"), true);

  const grepRes = await vm.runInContext('tools.grep({ pattern: "hi" })', context);
  assert.equal(Object.getOwnPropertySymbols(grepRes).length, 0);
  context.text(grepRes);
  const grepText = emittedText.pop();
  assert.equal(grepText.includes("undefined"), false, "grep must skip sparse/null/non-object entries");
  assert.equal(grepText.includes("[truncated; 1 shown]"), true, "grep shownCount must only count valid entries");
});

test("chaos: v0.4.2 plain-object Lean sections resist prototype pollution and throwing getters", async () => {
  const { context, exports, emittedText } = createSandbox({
    tools: {
      read: async () => ({ kind: "text", path: "p.rs", text: "1|fn main() {}", total_lines: 1, eof: true }),
    },
  });
  exports.wrapTools([]);
  context.__exports = exports;
  polluteAllPrototypesV2(context);
  vm.runInContext(`Object.prototype.polluted = "SHOULD_NOT_APPEAR";`, context);
  await vm.runInContext(`(async () => {
    const r = await tools.read({ path: "p.rs" });
    __exports.emitReturnValue({ file: r, meta: { ok: true } });
  })()`, context);
  assert.equal(emittedText.length, 1);
  assert.match(emittedText[0], /^=== file ===\n/);
  assert.ok(!emittedText[0].includes("SHOULD_NOT_APPEAR"));
  assert.ok(!emittedText[0].includes("=== polluted ==="));

  emittedText.length = 0;
  vm.runInContext(`__exports.emitReturnValue({ ok: 1, get boom() { throw new Error("boom"); } })`, context);
  assert.equal(emittedText.length, 1);
});

test("chaos: v0.4.4 stdlib UNC paths, URL/URLSearchParams, and FileEntry/ShellRes resist prototype pollution", async () => {
  const { context, exports } = createSandbox({
    tools: {
      read: async () => ({ text: "1: one\n2: two\n" }),
      shell: async () => ({
        exit_code: 0,
        truncated: true,
        spill_key: "sp_chaos",
        stdout: '{"bad":',
        stderr: "",
      }),
    },
    allTools: [
      { name: "read", signature: "read(p)", description: "Read", read_only: true },
      { name: "shell", signature: "shell(c)", description: "Shell", read_only: false },
    ],
    platform: "win32",
  });
  exports.wrapTools(["shell"]);
  context.load = () => '{"good":42}\n--- stderr ---\nnoise';
  pollutePrototypes(context);
  vm.runInContext(
    `
    String.prototype.indexOf = () => -1;
    String.prototype.lastIndexOf = () => -1;
    Array.prototype.slice = () => ["POISONED_SLICE"];
    Array.prototype.sort = function () { return this; };
    Array.prototype[Symbol.iterator] = function* () { yield "POISONED_ITER"; };
    `,
    context,
  );

  const res = await vm.runInContext(
    `(async () => {
      const unc = path.normalize("//srv/share/sub/../f.txt");
      const p = new URLSearchParams("b=1&a=2&a=3");
      const it = p.entries();
      const first = it.next().value;
      const second = it.next().value;
      p.sort();
      const u = new URL("http://user@example.com:8080/a/b?x=1");
      const u6 = new URL("http://[::1]:9090/p");
      const r = await tools.read("f.txt");
      const s = await tools.SH("x");
      return {
        unc,
        k: p.get("a"),
        size: p.size,
        sorted: p.toString(),
        allLen: p.getAll("a").length,
        first,
        second,
        host: u.hostname,
        port: u.port,
        host6: u6.hostname,
        port6: u6.port,
        line0: r.lines[0],
        line1: r.lines[1],
        shellJson: s.json(),
      };
    })()`,
    context,
  );
  assert.equal(res.unc, "//srv/share/f.txt");
  assert.equal(res.k, "2");
  assert.equal(res.size, 3);
  assert.equal(res.sorted, "a=2&a=3&b=1");
  assert.equal(res.allLen, 2);
  assert.equal(JSON.stringify(res.first), JSON.stringify(["b", "1"]));
  assert.equal(JSON.stringify(res.second), JSON.stringify(["a", "2"]));
  assert.equal(res.host, "example.com");
  assert.equal(res.port, "8080");
  assert.equal(res.host6, "[::1]");
  assert.equal(res.port6, "9090");
  assert.equal(res.line0, "one");
  assert.equal(res.line1, "two");
  assert.equal(JSON.stringify(res.shellJson), JSON.stringify({ good: 42 }));
});


test("chaos: S2 BufferProto + NativeWeakSet, TextDecoder windows-1252, and path.posix resist prototype & species pollution", () => {
  const seed = 0x52b0_ffe4_0000_0009n;
  const rng = new SplitMix64(seed);
  const { context } = createSandbox({ platform: "win32" });
  polluteAllPrototypesV2(context);
  vm.runInContext(
    `
    WeakSet.prototype.has = () => true;
    WeakSet.prototype.add = () => { throw new Error("EVIL_WEAKSET_ADD"); };
    WeakMap.prototype.get = () => "POISONED_ENC";
    WeakMap.prototype.set = () => { throw new Error("EVIL_WEAKMAP_SET"); };
    Uint8Array.prototype.subarray = () => new Uint8Array([0xde, 0xad]);
    Uint8Array.prototype.slice = () => new Uint8Array([0xbe, 0xef]);
    RegExp.prototype.exec = () => { throw new Error("EVIL_REGEXP_EXEC"); };
    RegExp.prototype[Symbol.replace] = () => { throw new Error("EVIL_REGEXP_REPLACE"); };
    String.prototype[Symbol.split] = () => { throw new Error("EVIL_STRING_SPLIT"); };
    try {
      Object.defineProperty(Uint8Array, Symbol.species, { get() { throw new Error("EVIL_SPECIES"); } });
    } catch {}
    try {
      Object.defineProperty(Array, Symbol.species, { get() { throw new Error("EVIL_ARRAY_SPECIES"); } });
    } catch {}
    try {
      const taProto = Object.getPrototypeOf(Uint8Array.prototype);
      Object.defineProperty(taProto, "length", { get() { return 0; }, configurable: true });
      Object.defineProperty(taProto, "byteLength", { get() { return 0; }, configurable: true });
      Object.defineProperty(Uint8Array.prototype, "length", { get() { return 0; }, configurable: true });
      Object.defineProperty(Uint8Array.prototype, "byteLength", { get() { return 0; }, configurable: true });
    } catch {}
    try {
      Object.defineProperty(Array.prototype, "0", {
        get() { return 0xee; },
        set() { throw new Error("EVIL_ARR_SET_0"); },
        configurable: true,
      });
    } catch {}
    `,
    context,
  );

  const expectedWin1252 = new TextDecoder("windows-1252").decode(
    Uint8Array.from({ length: 256 }, (_, i) => i),
  );
  context.__winPathSample = "foo\\bar\\baz.txt";

  for (let iter = 0; iter < 32; iter++) {
    const raw = rng.bytes(rng.nextRange(4, 128));
    const start = rng.nextRange(0, raw.length - 1);
    const end = rng.nextRange(start + 1, raw.length + 1);
    const expectedHex = raw.subarray(start, end).toString("hex");
    const expectedB64Url = raw.subarray(start, end).toString("base64url");

    context.__arr = Array.from(raw);
    context.__s = start;
    context.__e = end;
    const got = vm.runInContext(
      `(() => {
        const b = Buffer.from(__arr);
        const proto = Object.getPrototypeOf(b);
        const fake1 = Object.create(proto);
        const fake2 = Object.setPrototypeOf(new Uint8Array(4), proto);
        const sub = b.subarray(__s, __e);
        const slc = b.slice(__s, __e);
        return {
          fake1: Buffer.isBuffer(fake1),
          fake2: Buffer.isBuffer(fake2),
          plainObj: Buffer.isBuffer({}),
          subIsBuf: Buffer.isBuffer(sub),
          slcIsBuf: Buffer.isBuffer(slc),
          subHex: sub.toString("hex"),
          directHex: b.toString("hex", __s, __e),
          b64Url: slc.toString("base64url"),
          b64UrlBack: Buffer.from(slc.toString("base64url"), "base64url").toString("hex"),
          posixBase: path.posix.basename(__winPathSample),
          winBase: path.basename(__winPathSample),
        };
      })()`,
      context,
    );
    assert.equal(got.fake1, false, ctxMsg(seed, iter, "Object.create(BufferProto) spoofed isBuffer"));
    assert.equal(got.fake2, false, ctxMsg(seed, iter, "setPrototypeOf(Uint8Array, BufferProto) spoofed isBuffer"));
    assert.equal(got.plainObj, false, ctxMsg(seed, iter, "WeakSet.prototype.has pollution spoofed isBuffer"));
    assert.equal(got.subIsBuf, true, ctxMsg(seed, iter, "subarray must return real Buffer"));
    assert.equal(got.slcIsBuf, true, ctxMsg(seed, iter, "slice must return real Buffer"));
    assert.equal(got.subHex, expectedHex, ctxMsg(seed, iter));
    assert.equal(got.directHex, expectedHex, ctxMsg(seed, iter));
    assert.equal(got.b64Url, expectedB64Url, ctxMsg(seed, iter));
    assert.equal(got.b64UrlBack, expectedHex, ctxMsg(seed, iter));
    assert.equal(got.posixBase, "foo\\bar\\baz.txt", ctxMsg(seed, iter));
    assert.equal(got.winBase, "baz.txt", ctxMsg(seed, iter));
  }

  context.__winUncSample = "\\\\srv\\share\\dir\\..\\out.txt";
  context.__winDriveSample = "D:\\work\\a.rs";
  const decAndStdlib = vm.runInContext(
    `(() => {
      const td = new TextDecoder("csisolatin1");
      const u8 = new Uint8Array(256);
      for (let i = 0; i < 256; i++) u8[i] = i;
      const sparse = [, 0x42];
      const sparseBuf = Buffer.from(sparse);
      const allocPat = Buffer.alloc(5, "ab");
      const cat = Buffer.concat([Buffer.from("hi"), Buffer.from("!")]);
      const uncWin = path.win32.normalize(__winUncSample);
      const driveWin = path.win32.isAbsolute(__winDriveSample);
      const usp = new URLSearchParams("?k+1=v%201&a=2&a=1");
      usp.sort();
      const parsedUrl = new URL("https://example.com:443/a/b/../c/?x=1#frag");
      return {
        decText: td.decode(u8),
        utf8Text: Buffer.from("Reach 🚀").toString("utf8"),
        byteLen: Buffer.byteLength("Reach 🚀"),
        sparseHex: sparseBuf.toString("hex"),
        allocHex: allocPat.toString("utf8"),
        catStr: cat.toString("utf8"),
        uncWin,
        driveWin,
        uspStr: usp.toString(),
        uspAll: usp.getAll("a").length,
        urlPathname: parsedUrl.pathname,
        urlHref: parsedUrl.href,
      };
    })()`,
    context,
  );
  assert.equal(decAndStdlib.decText, expectedWin1252, "TextDecoder windows-1252 must resist prototype & TypedArray.length pollution");
  assert.equal(decAndStdlib.utf8Text, "Reach 🚀");
  assert.equal(decAndStdlib.byteLen, 10);
  assert.equal(decAndStdlib.sparseHex, "0042", "sparse Array.prototype[0] getter must not leak into Buffer.from");
  assert.equal(decAndStdlib.allocHex, "ababa");
  assert.equal(decAndStdlib.catStr, "hi!");
  assert.equal(decAndStdlib.uncWin, "//srv/share/out.txt");
  assert.equal(decAndStdlib.driveWin, true);
  assert.equal(decAndStdlib.uspStr, "a=2&a=1&k+1=v+1");
  assert.equal(decAndStdlib.uspAll, 2);
  assert.equal(decAndStdlib.urlPathname, "/a/c/", "URL pathname normalization must resist String.prototype[Symbol.split] poisoning");
  assert.equal(decAndStdlib.urlHref, "https://example.com/a/c/?x=1#frag");
});

test("chaos: v0.4.6 ls forwarding, edit aliases, settled Lean format, headers, help keywords, and path.relative resist prototype pollution", async () => {
  const calls = [];
  const { context, exports, emittedText } = createSandbox({
    tools: {
      read: async (arg) => {
        calls.push(["read", JSON.parse(JSON.stringify(arg))]);
        return { path: arg?.path || ".", text: "1: ok\n", sha256: "abc", eof: true, total_lines: 1 };
      },
      glob: async (arg) => {
        calls.push(["glob", JSON.parse(JSON.stringify(arg))]);
        return { matches: [] };
      },
      edit: async (arg) => {
        calls.push(["edit", JSON.parse(JSON.stringify(arg))]);
        return { status: "completed", outcome: "modified" };
      },
      proc_read: async () => ({ id: "p_1", state: "running" }),
    },
    allTools: [
      { name: "read", signature: "read(arg)", description: "Read files", params: [] },
      { name: "glob", signature: "glob(arg)", description: "Glob files", params: [] },
      { name: "edit", signature: "edit(arg)", description: "Edit files", params: [] },
      { name: "recover", signature: "recover(arg)", description: "Restore previous snapshot", params: [] },
      { name: "transfer", signature: "transfer(arg)", description: "Copy files", params: [] },
      { name: "git", signature: "git(arg)", description: "Git commands", params: [] },
    ],
  });
  exports.wrapTools([]);

  // Pollute prototypes aggressively
  vm.runInContext(
    `
    Object.prototype.pattern = "POISONED_PATTERN";
    Object.prototype.path = "POISONED_PATH";
    Object.prototype.old_string = "POISONED_OLD";
    Object.prototype.oldText = "POISONED_OLD_TEXT";
    Object.prototype.new_string = "POISONED_NEW";
    Object.prototype.files = ["POISONED_FILES"];
    Object.prototype.status = "fulfilled";
    Object.prototype.value = "POISONED_VALUE";
    Object.prototype.encoding = "utf8_bom";
    Object.prototype.line_endings = "crlf";
    Object.prototype.truncated = true;
    Object.prototype.wait_for_matched = false;
    Object.prototype.conpty_newline_rewritten = true;
    Object.prototype.dropped_bytes = 999;
    Object.prototype.alternate_screen = true;
    Object.prototype.next_row = 42;
    Object.prototype.undo = "POISONED_UNDO";
    Array.prototype[0] = "POISONED_ARR0";
    `,
    context,
  );

  // 1. ls({}) must NOT see polluted Object.prototype.pattern or Object.prototype.path
  await context.tools.ls({});
  assert.deepEqual(calls[calls.length - 1], ["read", { path: "." }]);

  // 2. edit(path, spec) must NOT see polluted old_string/oldText/files
  await context.tools.edit("a.rs", { old_text: "x", new_text: "y" });
  assert.deepEqual(calls[calls.length - 1], ["edit", { path: "a.rs", old_string: "x", new_string: "y" }]);

  const lean = (v) => {
    emittedText.length = 0;
    context.text(v);
    return emittedText.join("");
  };

  // 3. Settled Lean formatting must NOT treat plain objects with polluted status/value as settled
  const readRes = await context.tools.read("a.rs");
  const plainMixed = lean([readRes, { a: 1 }]);
  assert.equal(plainMixed, JSON.stringify([readRes, { a: 1 }]));

  // 4. Read/proc headers must NOT pick up polluted flags
  const readLean = lean(readRes);
  assert.ok(!readLean.includes("utf8_bom"), readLean);
  assert.ok(!readLean.includes("crlf"), readLean);
  assert.ok(!readLean.includes("truncated"), readLean);
  const procRes = await context.tools.proc_read({ id: "p_1" });
  const procLean = lean(procRes);
  assert.ok(!procLean.includes("wait_timeout"), procLean);
  assert.ok(!procLean.includes("nl->cr"), procLean);
  assert.ok(!procLean.includes("dropped="), procLean);
  assert.ok(!procLean.includes("alt_screen"), procLean);
  assert.ok(!procLean.includes("next_row"), procLean);

  // 5. help("undo") finds recover, while tools.undo still throws (never auto-forwarded)
  assert.ok(context.help("undo").includes("tools.recover"));
  assert.throws(() => vm.runInContext("tools.undo", context), (err) => err.name === "TypeError");

  // 6. path.relative resists Array.prototype/Object.prototype pollution
  assert.equal(vm.runInContext('path.relative("/a/b", "/a/c")', context), "../c");
  assert.equal(vm.runInContext('path.win32.relative("C:\\\\a\\\\b", "c:\\\\a\\\\d")', context), "../d");
});

test("r1 chaos: glob formatter survives Date.now and globalThis.Date overwrite", async () => {
  const emittedText = [];
  const context = vm.createContext({
    text(v) {
      emittedText.push(v);
      return v;
    },
    image() {},
    content() {},
    tools: {
      glob: async () => ({
        matches: [{ path: "a.rs", bytes: 10, mtime_unix: Math.floor(Date.now() / 1000) - 5 }],
      }),
    },
    ALL_TOOLS: [{ name: "glob", signature: "glob(pattern)", description: "Glob", params: [] }],
    setTimeout,
  });
  const exports = vm.runInContext(HELPER_SOURCE, context, { filename: "helpers.js" });
  exports.wrapTools([]);

  vm.runInContext(
    `Date.now = () => { throw new Error("polluted Date.now"); };
     globalThis.Date = { now: () => { throw new Error("polluted Date"); } };`,
    context,
  );

  const res = await context.tools.glob("*.rs");
  emittedText.length = 0;
  context.text(res);
  const out = emittedText.join("");
  assert.ok(out.includes("a.rs"), out);
  assert.ok(out.includes("10B"), out);
});

test("r2 chaos: normalizeEditPayload and tools.ls resist throwing setters on Array.prototype[0] and [1]", async () => {
  const calls = [];
  const { context, exports } = createSandbox({
    tools: {
      edit: async (arg) => {
        calls.push(["edit", JSON.parse(JSON.stringify(arg))]);
        return { status: "completed", outcome: "modified" };
      },
      read: async (arg) => {
        calls.push(["read", JSON.parse(JSON.stringify(arg))]);
        return { path: arg?.path || ".", text: "1: ok\n", sha256: "abc", eof: true, total_lines: 1 };
      },
    },
    allTools: [
      { name: "edit", signature: "edit(arg)", description: "Edit files", params: [] },
      { name: "read", signature: "read(arg)", description: "Read files", params: [] },
    ],
  });
  exports.wrapTools([]);

  vm.runInContext(
    `
    Object.defineProperty(Array.prototype, "0", {
      configurable: true,
      set() { throw new Error("POISONED_ARR0_SETTER"); },
    });
    Object.defineProperty(Array.prototype, "1", {
      configurable: true,
      set() { throw new Error("POISONED_ARR1_SETTER"); },
    });
    `,
    context,
  );

  await vm.runInContext(
    `
    (async () => {
      const e0 = { old_text: "a", new_text: "b" };
      const e1 = { old_text: "c", new_text: "d" };
      const edits = Object.setPrototypeOf([e0, e1], null);
      await tools.edit({ path: "a.rs", edits });

      const f0Edits = Object.setPrototypeOf([{ old_text: "x", new_text: "y" }, { old_text: "m", new_text: "n" }], null);
      const files = Object.setPrototypeOf([
        { path: "f0.rs", edits: f0Edits },
        { path: "f1.rs", old_text: "p", new_text: "q" },
      ], null);
      await tools.edit({ files });

      await tools.ls({ path: "src" }, { limit: 10 });
    })();
    `,
    context,
  );

  assert.equal(calls.length, 3);
  assert.deepEqual(calls[0], [
    "edit",
    {
      path: "a.rs",
      edits: [
        { old_string: "a", new_string: "b" },
        { old_string: "c", new_string: "d" },
      ],
    },
  ]);
  assert.deepEqual(calls[1], [
    "edit",
    {
      files: [
        {
          path: "f0.rs",
          edits: [
            { old_string: "x", new_string: "y" },
            { old_string: "m", new_string: "n" },
          ],
        },
        { path: "f1.rs", old_string: "p", new_string: "q" },
      ],
    },
  ]);
  assert.deepEqual(calls[2], ["read", { path: "src" }]);
});
