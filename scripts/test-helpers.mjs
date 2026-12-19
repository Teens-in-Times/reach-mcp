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

function loadConcatenatedHelpers() {
  return MODULE_FILES.map((name) => fs.readFileSync(path.join(JS_DIR, name), "utf8")).join("\n");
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
  const exports = vm.runInContext(loadConcatenatedHelpers(), context, {
    filename: "helpers.js",
  });

  return { context, exports, emittedText, emittedImages, emittedContent };
}

test("ArrayBuffer and TypedArray guards reject >64 MiB and resizable buffers", () => {
  const { context } = createSandbox();

  assert.throws(
    () => vm.runInContext("new ArrayBuffer(64 * 1024 * 1024 + 1)", context),
    (err) => err.name === "RangeError" && /allocation failed/i.test(err.message),
  );

  assert.throws(
    () => vm.runInContext("new ArrayBuffer(8, { maxByteLength: 16 })", context),
    (err) => err.name === "RangeError" && /Resizable ArrayBuffers are disabled/i.test(err.message),
  );

  // Valid small allocation still works
  const len = vm.runInContext("new ArrayBuffer(16).byteLength", context);
  assert.equal(len, 16);

  // TypedArray > 64 MiB rejected
  assert.throws(
    () => vm.runInContext("new Uint8Array(64 * 1024 * 1024 + 1)", context),
    (err) => err.name === "RangeError" && /allocation failed/i.test(err.message),
  );

  assert.throws(
    () => vm.runInContext("new Uint32Array(16 * 1024 * 1024 + 1)", context),
    (err) => err.name === "RangeError" && /allocation failed/i.test(err.message),
  );

  // resize() is locked and throws RangeError when supported by host engine
  if (typeof ArrayBuffer.prototype.resize === "function") {
    assert.throws(
      () => vm.runInContext("new ArrayBuffer(8).resize(16)", context),
      (err) => err.name === "RangeError" && /Resizable ArrayBuffers are disabled/i.test(err.message),
    );
  }
});

test("installInputs enforces strict INPUTS proxy and read-only semantics", () => {
  const { context, exports } = createSandbox();
  const raw = vm.runInContext(
    'Object.assign(Object.create(null), { alpha: "ok", count: 42 })',
    context,
  );
  exports.installInputs(raw);

  assert.equal(vm.runInContext("INPUTS.alpha", context), "ok");
  assert.equal(vm.runInContext("INPUTS.count", context), 42);
  assert.equal(vm.runInContext("INPUTS.then", context), undefined);

  // Unknown key throws ReferenceError listing available keys
  assert.throws(
    () => vm.runInContext("INPUTS.missingKey", context),
    (err) =>
      err.name === "ReferenceError" &&
      err.message.includes("Unknown INPUTS key") &&
      err.message.includes('"alpha"') &&
      err.message.includes('"count"'),
  );

  // Mutation fails in strict mode
  assert.throws(
    () => vm.runInContext('"use strict"; INPUTS.alpha = "mutated";', context),
    (err) => err.name === "TypeError",
  );
  assert.equal(vm.runInContext("INPUTS.alpha", context), "ok");

  // Lowercase `inputs` alias matches INPUTS, rejects unknown keys, and can be locally shadowed
  assert.equal(vm.runInContext("inputs.alpha", context), "ok");
  assert.equal(
    vm.runInContext('Object.getOwnPropertyDescriptor(globalThis, "inputs").enumerable', context),
    false,
  );
  assert.throws(
    () => vm.runInContext("inputs.missingKey", context),
    (err) => err.name === "ReferenceError" && err.message.includes("Unknown INPUTS key"),
  );
  assert.equal(vm.runInContext("(() => { const inputs = 123; return inputs; })()", context), 123);
});

test("wrapTools uses injected mutatingOrExecTools, supports inDir, and suggests aliases", () => {
  const calls = [];
  const rawTools = {
    read(payload) {
      calls.push(["read", payload]);
      return { ok: true, payload };
    },
    glob(payload) {
      calls.push(["glob", payload]);
      return { ok: true, payload };
    },
    grep(payload) {
      calls.push(["grep", payload]);
      return { ok: true, payload };
    },
  };
  const allTools = [
    { name: "read", signature: "read({ path, cwd? })", description: "Read file", read_only: true },
    { name: "glob", signature: "glob({ pattern, cwd? })", description: "Glob files", read_only: true },
    { name: "grep", signature: "grep({ pattern, cwd? })", description: "Grep files", read_only: true },
  ];

  // Test 1: custom injected mutating list triggers read-only Explore hint
  const { context, exports } = createSandbox({ tools: rawTools, allTools });
  exports.wrapTools(["custom_mutator", "write"]);

  assert.throws(
    () => vm.runInContext("tools.custom_mutator", context),
    (err) =>
      err.name === "TypeError" &&
      err.message.includes("read-only Explore cell"),
  );

  assert.throws(
    () => vm.runInContext("tools.write_file", context),
    (err) =>
      err.name === "TypeError" &&
      err.message.includes("tools.write") &&
      err.message.includes("read-only Explore cell"),
  );

  // Because `shell` was NOT passed in mutatingTools here, it should NOT report read-only restriction
  assert.throws(
    () => vm.runInContext("tools.shell", context),
    (err) =>
      err.name === "TypeError" &&
      err.message.includes("Unknown tool tools.shell.") &&
      !err.message.includes("read-only Explore cell"),
  );

  // Alias suggestion for `ls` points to read & glob signatures
  assert.throws(
    () => vm.runInContext("tools.ls", context),
    (err) =>
      err.name === "TypeError" &&
      err.message.includes("tools.read({ path, cwd? })") &&
      err.message.includes("tools.glob({ pattern, cwd? })"),
  );

  // inDir relative / nested / absolute path handling
  vm.runInContext('inDir("/repo").read("src/main.rs")', context);
  vm.runInContext('inDir("/repo").inDir("./sub/").glob("*.rs")', context);
  vm.runInContext('inDir("/repo").grep({ pattern: "foo", cwd: "/abs/other" })', context);
  vm.runInContext('inDir("/repo").grep({ pattern: "bar", dir: "nested" })', context);

  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [
    ["read", { path: "src/main.rs", cwd: "/repo" }],
    ["glob", { pattern: "*.rs", cwd: "/repo/sub/" }],
    ["grep", { pattern: "foo", cwd: "/abs/other" }],
    ["grep", { pattern: "bar", cwd: "/repo/nested" }],
  ]);
});

test("wrapTools ignores Set.prototype pollution for mutatingOrExecTools", () => {
  const { context, exports } = createSandbox({
    tools: { read: () => "ok" },
    allTools: [{ name: "read", signature: "read()", description: "read", read_only: true }],
  });
  exports.wrapTools(["shell"]);
  vm.runInContext("Set.prototype.has = () => false;", context);

  assert.throws(
    () => vm.runInContext("tools.shell", context),
    (err) => err.name === "TypeError" && err.message.includes("read-only Explore cell"),
  );
});

test("wrapTools omits Explore/Exec advice in unified read-only cells", () => {
  const { context, exports } = createSandbox({
    tools: { read: () => "ok" },
    allTools: [{ name: "read", signature: "read()", description: "read", read_only: true }],
  });
  exports.wrapTools(["shell", "write"], "unified");

  assert.throws(
    () => vm.runInContext("tools.shell", context),
    (err) =>
      err.name === "TypeError" &&
      err.message.includes("read-only cell under current scopes") &&
      !err.message.includes("Explore") &&
      !err.message.includes("use the Exec tool"),
  );

  assert.throws(
    () => vm.runInContext("tools.write_file", context),
    (err) =>
      err.name === "TypeError" &&
      err.message.includes("tools.write") &&
      err.message.includes("read-only cell under current scopes") &&
      !err.message.includes("Explore") &&
      !err.message.includes("use the Exec tool"),
  );
});

test("as_settled, stream_settled, and emitReturnValue work as expected", async () => {
  const { context, exports, emittedText } = createSandbox();

  // emitReturnValue emits when no explicit output was called
  exports.emitReturnValue("auto-value");
  assert.deepEqual(emittedText, ["auto-value"]);

  // Explicit text() call suppresses emitReturnValue
  vm.runInContext('text("manual")', context);
  exports.emitReturnValue("should-be-suppressed");
  assert.deepEqual(emittedText, ["auto-value", "manual"]);

  // as_settled yields fulfillment order with original index
  const settled = await vm.runInContext(
    `(async () => {
      const out = [];
      const p0 = new Promise((r) => setTimeout(() => r("slow"), 15));
      const p1 = Promise.resolve("fast");
      const p2 = Promise.reject("boom");
      for await (const item of as_settled([p0, p1, p2])) {
        out.push(item);
      }
      return out;
    })()`,
    context,
  );
  assert.equal(settled.length, 3);
  assert.equal(settled[0].status, "fulfilled");
  assert.equal(settled[0].value, "fast");
  assert.equal(settled[1].status, "rejected");
  assert.equal(settled[1].reason, "boom");
  assert.equal(settled[2].status, "fulfilled");
  assert.equal(settled[2].value, "slow");

  // stream_settled invokes callback for each settled entry and rejects non-function callback
  const streamed = await vm.runInContext(
    `(async () => {
      const seen = [];
      await stream_settled(new Map([["a", Promise.resolve(1)], ["b", Promise.resolve(2)]]), (r) => {
        seen.push([r.index, r.value]);
      });
      return seen;
    })()`,
    context,
  );
  assert.deepEqual(JSON.parse(JSON.stringify(streamed)), [
    ["a", 1],
    ["b", 2],
  ]);

  await assert.rejects(
    () => vm.runInContext("stream_settled([], 'not-a-fn')", context),
    (err) => err.name === "TypeError" && /callback/i.test(err.message),
  );
});

test("btoa and atob handle ASCII, Latin-1, whitespace, invalid inputs, and max length guard", () => {
  const { context } = createSandbox();

  // ASCII round-trip
  assert.equal(vm.runInContext('btoa("hello world")', context), "aGVsbG8gd29ybGQ=");
  assert.equal(vm.runInContext('atob("aGVsbG8gd29ybGQ=")', context), "hello world");

  // Latin-1 round-trip
  const latin1RoundTrip = vm.runInContext(
    'atob(btoa("\\x00\\x7f\\x80\\xff")) === "\\x00\\x7f\\x80\\xff"',
    context,
  );
  assert.equal(latin1RoundTrip, true);

  // >0xFF rejection
  assert.throws(
    () => vm.runInContext('btoa("\\u0100")', context),
    (err) => err.name === "RangeError" && /Latin1/i.test(err.message),
  );

  // Invalid base64 rejection
  assert.throws(
    () => vm.runInContext('atob("a")', context),
    (err) => err.name === "RangeError" && /InvalidCharacterError/i.test(err.message),
  );
  assert.throws(
    () => vm.runInContext('atob("a===")', context),
    (err) => err.name === "RangeError" && /InvalidCharacterError/i.test(err.message),
  );
  assert.throws(
    () => vm.runInContext('atob("ab!d")', context),
    (err) => err.name === "RangeError" && /InvalidCharacterError/i.test(err.message),
  );

  // ASCII whitespace stripped
  assert.equal(vm.runInContext('atob("  aGVs\\t\\nbG8= \\r\\f")', context), "hello");

  // Max length guard on btoa (> 16 MiB)
  assert.throws(
    () => vm.runInContext('btoa("a".repeat(16 * 1024 * 1024 + 1))', context),
    (err) => err.name === "RangeError" && /maximum length/i.test(err.message),
  );
});
