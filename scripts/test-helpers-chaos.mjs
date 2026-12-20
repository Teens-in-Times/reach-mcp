import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const JS_DIR = path.resolve(__dirname, "..", "src", "code_mode", "js");
const MODULE_FILES = [
  "01_guards.js",
  "02_inputs.js",
  "03_tools.js",
  "04_async.js",
  "05_base64.js",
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

function createSandbox({ tools = {}, allTools = [] } = {}) {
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

test("chaos: wrapTools mutating guards, split vs unified surface, inDir nesting, and prototype pollution", () => {
  const seed = 0x7001_5eed_0000_0003n;
  const rng = new SplitMix64(seed);
  const allReadTools = ["read", "read_many", "glob", "grep", "info"];
  const allMutatingTools = ["write", "edit", "apply_patch", "delete", "rename", "shell", "terminal_open"];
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

    // Nested inDir path propagation
    if (enabledRead.includes("read")) {
      const base = rng.choose(["/repo", "C:\\work\\", "~/proj", "./rel"]);
      const hops = rng.nextRange(1, 4);
      let expr = `inDir(${JSON.stringify(base)})`;
      for (let h = 0; h < hops; h++) {
        expr += `.inDir(${JSON.stringify(rng.choose(relSegments))})`;
      }
      expr += '.read("file.txt")';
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

    // Empty / invalid inDir argument throws TypeError
    assert.throws(
      () => vm.runInContext('inDir("")', context),
      (err) => err.name === "TypeError",
      ctxMsg(seed, iter, "inDir('') must throw TypeError"),
    );
    assert.throws(
      () => vm.runInContext('inDir(123)', context),
      (err) => err.name === "TypeError",
      ctxMsg(seed, iter, "inDir(123) must throw TypeError"),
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
