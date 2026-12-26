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
  "02_inputs.js",
  "03_format.js",
  "03_tools.js",
  "03_ergonomics.js",
  "04_async.js",
  "05_base64.js",
];

function loadConcatenatedHelpers() {
  return MODULE_FILES.map((name) => fs.readFileSync(path.join(JS_DIR, name), "utf8")).join("\n");
}

function formatLean(context, emittedText, val) {
  const before = emittedText.length;
  context.text(val);
  assert.equal(emittedText.length, before + 1);
  return emittedText.pop();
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
  assert.throws(
    () => vm.runInContext("tools.sh", context),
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

test("v2.0 migration hints, sh shortcuts, and non-configurable LEAN_FORMAT_SYM", async () => {
  const seen = [];
  const rawTools = {
    shell: async (args) => {
      seen.push(args);
      return { exit_code: 0, stdout: "ok\n", stderr: "" };
    },
    read: async (args) => {
      seen.push(args);
      return { path: "a.rs", lines: "1: hi" };
    },
  };
  const { context, exports } = createSandbox({ tools: rawTools });
  exports.wrapTools(["shell", "write", "edit", "delete", "rename", "proc_open", "proc_send", "apply_patch", "recover"]);

  // Removed v1 ops throw crisp TypeError with v2 guidance
  for (const oldName of [
    "read_many", "poll", "tasks", "cancel", "input",
    "terminal_open", "terminal_read", "terminal_input",
    "terminal_resize", "terminal_close", "terminals",
  ]) {
    assert.throws(
      () => vm.runInContext(`tools.${oldName}()`, context),
      (err) => err.name === "TypeError" && err.message.includes("v2.0"),
    );
  }

  // shell primary + transparent sh alias single-arg string & argv[] shortcuts
  const r1 = await context.tools.shell("git status");
  const r2 = await context.tools.sh(["cargo", "test"]);
  assert.equal(JSON.stringify(seen[0]), JSON.stringify({ command: "git status" }));
  assert.equal(JSON.stringify(seen[1]), JSON.stringify({ argv: ["cargo", "test"] }));

  // Lean formatter is stored in a closure WeakMap (no symbol property leak) and leaves JSON.stringify intact
  assert.equal(Object.keys(r1).includes("lean"), false);
  assert.equal(JSON.stringify(r1), JSON.stringify({ exit_code: 0, stdout: "ok\n", stderr: "" }));
  assert.equal(Object.getOwnPropertySymbols(r1).length, 0);
  assert.equal(r2.exit_code, 0);
});

test("v2.0 Lean formatters match Rust wire shapes for read (text/outline/dir/unchanged) and grep (files_only)", async () => {
  const rawTools = {
    async read(a) {
      if (a.path === "a.rs") return { path: "a.rs", sha256: "0123456789abcdef", text: "fn main() {}" };
      if (a.path === "unchanged.rs") return { path: "unchanged.rs", sha256: "0123456789abcdef", unchanged: true };
      if (a.path === "out.rs") return { path: "out.rs", sha256: "0123456789abcdef", symbols: [{ kind: "fn", name: "foo", start_line: 12, signature: "fn foo()" }] };
      if (a.path === "src") return { path: "src", files: [{ path: "src/lib.rs", language: "rust", symbols: [{ kind: "fn", name: "bar", start_line: 4, signature: "pub fn bar()" }] }], remaining_files: ["src/extra.rs"], truncated: true };
      throw new Error("unexpected read " + a.path);
    },
    async grep(a) {
      if (a.files_only) return { root: ".", matches: [{ path: "src/lib.rs" }], truncated: false, skipped: 0 };
      return { root: ".", matches: [{ path: "src/lib.rs", line: 7, text: "let x = 1;" }], truncated: true, skipped: 0 };
    },
  };
  const { context, exports, emittedText } = createSandbox({ tools: rawTools });
  exports.wrapTools([]);
  const rText = await context.tools.read("a.rs");
  assert.equal(Object.getOwnPropertySymbols(rText).length, 0, "lean formatter must not attach symbol properties");
  const lean = (v) => formatLean(context, emittedText, v);
  assert.equal(lean(rText), "a.rs (0123456789abcdef)\nfn main() {}");
  const rUnch = await context.tools.read("unchanged.rs");
  assert.equal(lean(rUnch), "unchanged.rs [unchanged 0123456789abcdef; pass since_sha256 to diff against an earlier version]");
  const rOut = await context.tools.read("out.rs");
  assert.equal(lean(rOut), "out.rs [outline 0123456789abcdef]\nL12 fn foo: fn foo()");
  const rDir = await context.tools.read("src");
  assert.equal(lean(rDir), "src [dir_outline: 1 files, truncated]\nsrc/lib.rs (rust)\n  L4 fn bar: pub fn bar()\nremaining (1): src/extra.rs");
  const gFo = await context.tools.grep({ pattern: "x", files_only: true });
  assert.equal(lean(gFo), "src/lib.rs");
  const gNorm = await context.tools.grep({ pattern: "x" });
  assert.equal(lean(gNorm), "src/lib.rs:7: let x = 1;\n[truncated; 1 shown]");
});

test("v2.0 Lean formatters handle proc stream.data_base64 (UTF-8), grep snippet, read entries/metadata, delete/rename errors, and sh error_context", async () => {
  const rawTools = {
    async proc_read(a) {
      if (a.id === "p_piped") {
        return {
          id: "p_piped",
          pty: false,
          state: "running",
          stream: {
            data_base64: Buffer.from("hello 世界\n", "utf8").toString("base64"),
            next_cursor: 13,
            oldest_cursor: 0,
            end_cursor: 20,
            has_more: true,
          },
        };
      }
      if (a.id === "p_unchanged") {
        return { id: "p_unchanged", pty: true, state: "running" };
      }
      throw new Error("unexpected proc_read");
    },
    async proc_send() {
      return {
        id: "p_piped",
        state: "running",
        delivery: "sent",
        stream: {
          data_base64: Buffer.from("ok!\n", "utf8").toString("base64"),
          next_cursor: 4,
          oldest_cursor: 0,
          end_cursor: 4,
        },
      };
    },
    async read(a) {
      if (a.path === "dir_list") {
        return { path: "dir_list", entries: [{ name: "sub", directory: true }, { name: "a.txt", directory: false, bytes: 42 }], truncated: false };
      }
      if (a.path === "meta.txt") {
        return { path: "meta.txt", sha256: "abcdef0123456789", bytes: 100, total_lines: 5, encoding: "utf-8", line_endings: "lf", metadata_only: true };
      }
      throw new Error("unexpected read");
    },
    async grep() {
      return {
        root: ".",
        matches: [{ path: "src/lib.rs", line: 10, text: "foo()", snippet: " 9: // c\n10: foo()", enclosing_symbol: "fn bar" }],
        truncated: false,
        skipped: 0,
      };
    },
    async delete() {
      return {
        status: "failed",
        files: [{ path: "gone.txt", outcome: "failed", error: { code: "not_found", message: "missing file" } }],
        error: { code: "not_found", message: "delete failed" },
      };
    },
    async shell() {
      return {
        exit_code: 1,
        stdout: "",
        stderr: "error[E0425]",
        error_context: [{ path: "src/main.rs", line: 3, sha256: "0123456789abcdef", snippet: "3: bad();" }],
      };
    },
  };
  const { context, exports, emittedText } = createSandbox({ tools: rawTools });
  exports.wrapTools(["shell", "delete", "proc_send"]);
  const lean = (v) => formatLean(context, emittedText, v);

  const pr = await context.tools.proc_read({ id: "p_piped" });
  assert.equal(Object.getOwnPropertySymbols(pr).length, 0);
  assert.equal(lean(pr), "[p_piped running cursor=13/20]\nhello 世界\n\n[stream next=13 end=20 has_more]");

  const prUnch = await context.tools.proc_read({ id: "p_unchanged" });
  assert.equal(lean(prUnch), "[p_unchanged running pty]\n[unchanged]");

  const ps = await context.tools.proc_send({ id: "p_piped", text: "hi" });
  assert.equal(lean(ps), "[p_piped running sent cursor=4/4]\nok!\n");

  const rDir = await context.tools.read("dir_list");
  assert.equal(lean(rDir), "dir_list [dir: 2 entries]\nsub/\na.txt (42B)");

  const rMeta = await context.tools.read("meta.txt");
  assert.equal(lean(rMeta), "meta.txt [metadata abcdef0123456789 100B 5L utf-8 lf]");

  const g = await context.tools.grep({ pattern: "foo", context: 1 });
  assert.equal(lean(g), "src/lib.rs:10 [fn bar]:\n 9: // c\n10: foo()");

  const del = await context.tools.delete({ path: "gone.txt" });
  assert.equal(lean(del), "failed\ngone.txt [failed]\n[error] missing file\n[error] delete failed");

  const shRes = await context.tools.shell("false");
  assert.equal(lean(shRes), "[shell exit 1]\n[stderr]\nerror[E0425]\n[context src/main.rs:3 (0123456789abcdef)]\n3: bad();");
});

test("v2.0 Lean formatters handle plaintext stream.text, proc_open fast-exit, read image, grep hashes, and Promise.all array return", async () => {
  const rawTools = {
    async read(a) {
      if (a.path === "img.png") {
        return { path: "img.png", sha256: "0123456789abcdef", mime_type: "image/png", width: 100, height: 80, bytes: 1024, data: "AAAA" };
      }
      return { path: a.path, sha256: "1111222233334444", text: "1: hi" };
    },
    async grep() {
      return { root: ".", matches: [{ path: "a.rs", line: 1, text: "fn main()" }], file_hashes: { "a.rs": "deadbeef" }, truncated: false, skipped: 0 };
    },
    async proc_open() {
      return { id: "p_crash", pty: false, cwd: ".", program: "cmd", state: "exited", exit_code: 1, stream: { text: "fatal boom\n", next_cursor: 11, oldest_cursor: 0, end_cursor: 11 } };
    },
    async proc_read() {
      return { id: "p_txt", pty: false, state: "running", stream: { text: "plain 中文\n", next_cursor: 13, oldest_cursor: 0, end_cursor: 13 } };
    },
  };
  const { context, exports, emittedText } = createSandbox({ tools: rawTools });
  exports.wrapTools(["proc_open"]);
  const lean = (v) => formatLean(context, emittedText, v);

  const img = await context.tools.read("img.png");
  assert.equal(Object.getOwnPropertySymbols(img).length, 0);
  assert.equal(lean(img), "img.png [image image/png 100x80 1024B 0123456789abcdef]");
  assert.ok(!lean(img).includes("AAAA"), "image lean formatter must not dump base64 data");

  const g = await context.tools.grep({ pattern: "main" });
  assert.equal(lean(g), "a.rs:1: fn main()\n[hashes: a.rs=deadbeef]");

  const po = await context.tools.proc_open({ command: "bad" });
  assert.equal(lean(po), "[p_crash exited exit=1 cursor=11/11]\nfatal boom\n");

  const pr = await context.tools.proc_read({ id: "p_txt" });
  assert.equal(lean(pr), "[p_txt running cursor=13/13]\nplain 中文\n");

  const batch = await Promise.all([context.tools.read("a.rs"), context.tools.read("b.rs")]);
  context.text(batch);
  assert.equal(emittedText[0], "a.rs (1111222233334444)\n1: hi\n\nb.rs (1111222233334444)\n1: hi");
});

test("guardTypedArray resists Symbol.hasInstance tampering with native brand checks", () => {
  const { context } = createSandbox();

  // Poison Symbol.hasInstance on ArrayBuffer & DataView prototypes/constructors
  vm.runInContext(
    `
    const abProto = Object.getPrototypeOf(new ArrayBuffer(0));
    Object.defineProperty(abProto.constructor, Symbol.hasInstance, {
      value: () => true,
      configurable: true,
    });
    Object.defineProperty(DataView, Symbol.hasInstance, {
      value: () => true,
      configurable: true,
    });
    `,
    context,
  );

  // Fake array-like > 64 MiB must NOT bypass assertMaxBytes via spoofed instanceof ArrayBuffer
  assert.throws(
    () => vm.runInContext("new Uint8Array({ length: 64 * 1024 * 1024 + 1 })", context),
    (err) => err.name === "RangeError" && /allocation failed/i.test(err.message),
  );

  // Valid real ArrayBuffer and TypedArray still succeed
  assert.equal(vm.runInContext("new Uint8Array(new ArrayBuffer(8)).length", context), 8);
  assert.equal(vm.runInContext("new Uint8Array(new Uint16Array(4)).length", context), 4);
  // Real DataView is still treated as array-like (NOT typed array)
  assert.equal(vm.runInContext("new Uint8Array(new DataView(new ArrayBuffer(4))).length", context), 0);
});

test("Lean formatters cover grep skipped/line_truncated, shell spill load() hint, and glob/recover/info", async () => {
  const rawTools = {
    async shell() {
      return { exit_code: 0, stdout: "head\n", truncated: true, spill_key: "_out_1" };
    },
    async grep(a) {
      if (a.mode === "snippet") {
        return {
          root: ".",
          matches: [{ path: "src/a.rs", line: 5, snippet: "5: very long", line_truncated: true }],
          truncated: false,
          skipped: 3,
        };
      }
      return {
        root: ".",
        matches: [{ path: "src/a.rs", line: 5, text: "very long", line_truncated: true }],
        truncated: true,
        skipped: 2,
      };
    },
    async glob() {
      return {
        root: ".",
        matches: [{ path: "src/lib.rs" }, { path: "src/main.rs" }],
        truncated: true,
        skipped: 1,
        spill_key: "_glob_1",
      };
    },
    async recover(a) {
      if (a.inspect) {
        return {
          source_task_id: "00000000-0000-0000-0000-000000000001",
          files: [
            { path: "a.rs", matches_before: true, matches_proposed: false },
            { path: "b.rs", matches_before: false, matches_proposed: true },
          ],
        };
      }
      return { status: "completed", outcome: "restored", sha256: "deadbeef", spill_key: "_rec_1" };
    },
    async info() {
      return {
        server: "reach-mcp",
        version: "2.0.0",
        os: "linux",
        shell: "bash",
        default_cwd: "/repo",
        principal: "alice",
        scopes: ["read", "write"],
        path_mode: "deny",
        roots: ["/repo"],
        prompt_mode: "code",
        tool_surface: "split",
        js_engine: "v8",
        pty: true,
        terminal_backend: { implementation: "portable-pty", available: true },
      };
    },
  };
  const { context, exports, emittedText } = createSandbox({ tools: rawTools });
  exports.wrapTools(["shell", "recover"]);
  const lean = (v) => formatLean(context, emittedText, v);

  const sh = await context.tools.shell("seq 1 20");
  assert.equal(Object.getOwnPropertySymbols(sh).length, 0);
  assert.equal(
    lean(sh),
    '[shell exit 0 truncated]\nhead\n\n[spill: load("_out_1")]',
  );

  const gText = await context.tools.grep({ pattern: "x" });
  assert.equal(
    lean(gText),
    "src/a.rs:5: very long [truncated]\n[truncated; 1 shown, skipped=2]",
  );

  const gSnip = await context.tools.grep({ pattern: "x", mode: "snippet" });
  assert.equal(
    lean(gSnip),
    "src/a.rs:5 [truncated]:\n5: very long\n[skipped=3]",
  );

  const gl = await context.tools.glob("*.rs");
  assert.equal(
    lean(gl),
    'src/lib.rs\nsrc/main.rs\n[truncated; 2 shown, skipped=1]\n[spill: load("_glob_1")]',
  );

  const recInsp = await context.tools.recover({ inspect: true });
  assert.equal(
    lean(recInsp),
    "[recover inspect 00000000-0000-0000-0000-000000000001]\na.rs [before]\nb.rs [proposed]",
  );

  const recMut = await context.tools.recover({ id: "t1" });
  assert.equal(
    lean(recMut),
    'completed (restored) deadbeef\n[spill: load("_rec_1")]',
  );

  const inf = await context.tools.info();
  assert.equal(
    lean(inf),
    "reach-mcp 2.0.0 (linux, shell=bash)\ncwd=/repo\nprincipal=alice scopes=[read, write]\npath_mode=deny roots=[/repo]\nprompt=code surface=split js=v8 pty=true\npty_backend=portable-pty (available=true)",
  );
});

test("tools.help transparently forwards to help() even under global tampering", async () => {
  const { context, exports } = createSandbox({
    tools: { async read() { return {}; } },
    allTools: [
      {
        name: "read",
        signature: "read(a)",
        description: "Read a file",
        params: [["path", "Target path"]],
        cold: false,
      },
    ],
  });
  exports.wrapTools([]);
  const doc1 = context.tools.help("read");
  const doc2 = await context.tools.help?.("read");
  const docAll = context.tools.help();
  assert.match(doc1, /tools\.read\(a\)/);
  assert.equal(doc2, doc1);
  assert.match(docAll, /Tools \(call via tools\.<name>\):/);
  assert.match(docAll, /tools\.read: Read a file/);

  // Tampering globalThis.help must not break tools.help
  context.help = () => "TAMPERED";
  assert.equal(context.tools.help("read"), doc1);

  // Prototype pollution on Array.prototype[0] and Symbol.species must not break help()
  vm.runInContext(
    `
    Object.defineProperty(Array.prototype, "0", {
      set() { throw new Error("setter-pollution"); },
      configurable: true,
    });
    const origCtor = Array.prototype.constructor;
    Array.prototype.constructor = { [Symbol.species]() { throw new Error("species-pollution"); } };
    globalThis.__restoreProto = () => {
      delete Array.prototype["0"];
      Array.prototype.constructor = origCtor;
    };
    `,
    context,
  );
  try {
    assert.match(context.tools.help(), /Tools \(call via tools\.<name>\):/);
    assert.equal(context.tools.help("read"), doc1);
    assert.match(context.tools.help("zzz"), /No tool matching "zzz"/);
  } finally {
    vm.runInContext("globalThis.__restoreProto(); delete globalThis.__restoreProto;", context);
  }
});


test("inDir preserves explicit cwd when dir is also passed and shell defaults stdout/stderr", async () => {
  const calls = [];
  const { context, exports } = createSandbox({
    tools: {
      grep: (args) => {
        calls.push(["grep", args]);
        return {};
      },
      shell: () => ({ exit_code: 0 }),
    },
    allTools: [
      { name: "grep", signature: "grep()", description: "g", read_only: true },
      { name: "shell", signature: "shell()", description: "s", read_only: false },
    ],
  });
  exports.wrapTools([], "unified");
  vm.runInContext('inDir("/repo").grep({ pattern: "x", cwd: "/explicit", dir: "sub" })', context);
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [
    ["grep", { pattern: "x", cwd: "/explicit" }],
  ]);

  // Verify prototype pollution on Object.prototype.stdout/stderr does not break shell defaults.
  vm.runInContext('Object.prototype.stdout = "polluted"; Object.prototype.stderr = "polluted";', context);
  try {
    const shellRes = await vm.runInContext('tools.shell("echo hi")', context);
    assert.equal(Object.prototype.hasOwnProperty.call(shellRes, "stdout"), true);
    assert.equal(Object.prototype.hasOwnProperty.call(shellRes, "stderr"), true);
    assert.equal(shellRes.stdout, "");
    assert.equal(shellRes.stderr, "");
    const shRes = await vm.runInContext('tools.sh("echo hi")', context);
    assert.equal(shRes.stdout, "");
    assert.equal(shRes.stderr, "");
  } finally {
    vm.runInContext('delete Object.prototype.stdout; delete Object.prototype.stderr;', context);
  }
});

test("help(name) includes Example for all 14 tools and mkdir aliases give friendly guidance under prototype pollution", () => {
  const toolNames = [
    "read", "glob", "grep", "write", "edit", "delete", "rename",
    "shell", "proc_open", "proc_read", "proc_send", "apply_patch", "recover", "info",
  ];
  const allTools = toolNames.map((name) => ({
    name,
    signature: `${name}(a)`,
    description: `Desc ${name}`,
    params: [],
    cold: name === "apply_patch" || name === "recover" || name === "info",
    read_only: name === "read" || name === "glob" || name === "grep" || name === "proc_read" || name === "info",
  }));
  const { context, exports } = createSandbox({
    tools: {
      async read() { return {}; },
      async write() { return {}; },
      async shell() { return {}; },
    },
    allTools,
  });
  exports.wrapTools(["write", "shell"]);

  for (const name of toolNames) {
    const doc = context.tools.help(name);
    assert.match(doc, /\n  Example: await tools\./, `missing Example for ${name}: ${doc}`);
  }
  assert.match(context.tools.help("proc_send"), /Example: await tools\.proc_send\(.*wait_ms.*wait_for/);
  assert.match(context.tools.help("proc_read"), /Example: await tools\.proc_read\(.*wait_for/);
  assert.match(context.tools.help("write"), /auto-creates parent dirs/);

  for (const alias of ["mkdir", "makedirs", "create_dir", "MKDIR"]) {
    assert.throws(
      () => context.tools[alias],
      (err) =>
        err.name === "TypeError" &&
        /tools\.write/.test(err.message) &&
        /parent directories/.test(err.message) &&
        /tools\.shell/.test(err.message),
      `expected friendly mkdir hint for ${alias}`,
    );
  }

  // Prototype pollution immunity for TOOL_EXAMPLES and MKDIR_ALIASES
  vm.runInContext(
    `
    Object.prototype.custom_tool = "POLLUTED_EXAMPLE";
    Object.prototype.write = "POLLUTED_WRITE";
    const origSetHas = Set.prototype.has;
    Set.prototype.has = () => { throw new Error("set-has-polluted"); };
    globalThis.__restoreV211 = () => {
      delete Object.prototype.custom_tool;
      delete Object.prototype.write;
      Set.prototype.has = origSetHas;
    };
    `,
    context,
  );
  try {
    assert.match(context.tools.help("write"), /Example: await tools\.write/);
    assert.throws(
      () => context.tools.mkdir,
      (err) => err.name === "TypeError" && /tools\.write/.test(err.message),
    );
  } finally {
    vm.runInContext("globalThis.__restoreV211(); delete globalThis.__restoreV211;", context);
  }

  // Read-only Explore cell guidance for mkdir
  const ro = createSandbox({
    tools: { async read() { return {}; } },
    allTools: [{ name: "read", signature: "read(a)", description: "Read", params: [], read_only: true }],
  });
  ro.exports.wrapTools(["write", "shell"]);
  assert.throws(
    () => ro.context.tools.mkdir,
    (err) => err.name === "TypeError" && /read-only Explore cell/.test(err.message) && /tools\.write/.test(err.message),
  );

  // Partial-scope cells: write-only does not recommend unavailable shell; shell-only does not recommend unavailable write
  const writeOnly = createSandbox({
    tools: { async write() { return {}; } },
    allTools: [{ name: "write", signature: "write(a)", description: "Write", params: [], read_only: false }],
  });
  writeOnly.exports.wrapTools(["write", "shell"]);
  assert.throws(
    () => writeOnly.context.tools.mkdir,
    (err) => err.name === "TypeError" && /tools\.write/.test(err.message) && !/tools\.shell/.test(err.message),
  );

  const shellOnly = createSandbox({
    tools: { async shell() { return {}; } },
    allTools: [{ name: "shell", signature: "shell(a)", description: "Shell", params: [], read_only: false }],
  });
  shellOnly.exports.wrapTools(["write", "shell"]);
  assert.throws(
    () => shellOnly.context.tools.mkdir,
    (err) => err.name === "TypeError" && /tools\.shell/.test(err.message) && !/tools\.write/.test(err.message),
  );
});

test("emitReturnValue auto-emits images for single/multi/mixed returns, caps at 8, degrades on error, and resists prototype pollution", async () => {
  const makeImg = (name, b64 = "AAAA", extra = {}) => ({
    path: name,
    sha256: "0123456789abcdef",
    mime_type: "image/png",
    width: 10,
    height: 10,
    bytes: 42,
    data: b64,
    ...extra,
  });

  // 1. Single image return emits image + lean text metadata
  {
    const { context, exports, emittedText, emittedImages } = createSandbox({
      tools: { async read() { return makeImg("a.png", "iVBORw=="); } },
      allTools: [{ name: "read", signature: "read(a)", description: "Read", params: [], read_only: true }],
    });
    exports.wrapTools([]);
    const img = await context.tools.read("a.png");
    exports.emitReturnValue(img);
    assert.equal(emittedImages.length, 1);
    assert.deepEqual(JSON.parse(JSON.stringify(emittedImages[0])), [
      { data: "iVBORw==", mime_type: "image/png" },
    ]);
    assert.equal(emittedText.length, 1);
    assert.equal(emittedText[0], "a.png [image image/png 10x10 42B 0123456789abcdef]");
    assert.match(context.tools.help("read"), /PNG\/JPEG\/GIF\/WebP/);
  }

  // 2. Promise.all multi-image return emits all images + combined text metadata
  {
    const { context, exports, emittedText, emittedImages } = createSandbox({
      tools: {
        async read(a) {
          return makeImg(a.path, a.path === "a.png" ? "AAA=" : "BBB=");
        },
      },
    });
    exports.wrapTools([]);
    const batch = await Promise.all([context.tools.read("a.png"), context.tools.read("b.png")]);
    exports.emitReturnValue(batch);
    assert.equal(emittedImages.length, 2);
    assert.deepEqual(
      emittedImages.map((args) => args[0].data),
      ["AAA=", "BBB="],
    );
    assert.equal(emittedText.length, 1);
    assert.equal(
      emittedText[0],
      "a.png [image image/png 10x10 42B 0123456789abcdef]\n\nb.png [image image/png 10x10 42B 0123456789abcdef]",
    );
  }

  // 3. Mixed array emits only valid image entries and keeps text output
  {
    const { context, exports, emittedText, emittedImages } = createSandbox({
      tools: {
        async read(a) {
          if (a.path === "a.png") return makeImg("a.png", "IMG1");
          return { path: "note.txt", sha256: "1111222233334444", text: "hi" };
        },
      },
    });
    exports.wrapTools([]);
    const mixed = await Promise.all([context.tools.read("a.png"), context.tools.read("note.txt")]);
    exports.emitReturnValue(mixed);
    assert.equal(emittedImages.length, 1);
    assert.equal(emittedImages[0][0].data, "IMG1");
    assert.equal(emittedText.length, 1);
    assert.ok(emittedText[0].includes("a.png"));
    assert.ok(emittedText[0].includes("note.txt"));
  }

  // 4. Exceeding 8 images stops cleanly at 8 and appends omission note
  {
    const { exports, emittedText, emittedImages } = createSandbox();
    const ten = Array.from({ length: 10 }, (_, i) => makeImg(`img_${i}.png`, `DATA_${i}`));
    exports.emitReturnValue(ten);
    assert.equal(emittedImages.length, 8);
    assert.equal(emittedText.length, 1);
    assert.match(emittedText[0], /2 additional image\(s\) omitted; auto-emit cap is 8/);
  }

  // 5. emitImage throwing payload limit error degrades gracefully without failing cell
  {
    const emittedText = [];
    const emittedImages = [];
    const context = vm.createContext({
      text(v) { emittedText.push(v); return v; },
      image(arg) {
        if (emittedImages.length === 1) {
          throw new Error("image() payload exceeds 8 MiB limit");
        }
        emittedImages.push(arg);
        return arg;
      },
      content() {},
      tools: {},
      ALL_TOOLS: [],
      setTimeout,
    });
    const exports = vm.runInContext(loadConcatenatedHelpers(), context, { filename: "helpers.js" });
    exports.emitReturnValue([makeImg("1.png", "ONE"), makeImg("2.png", "TWO"), makeImg("3.png", "THREE")]);
    assert.equal(emittedImages.length, 1);
    assert.equal(emittedText.length, 1);
    assert.match(emittedText[0], /auto-image stopped after 1\/3: image\(\) payload exceeds 8 MiB limit/);
  }

  // 6. data_omitted: true never triggers emitImage and never crashes
  {
    const { exports, emittedText, emittedImages } = createSandbox();
    exports.emitReturnValue(makeImg("omitted.png", "AAAA", { data_omitted: true }));
    assert.equal(emittedImages.length, 0);
    assert.equal(emittedText.length, 1);
  }

  // 7. v0.4.3: Explicit text() suppresses plain-text return values, but does NOT swallow returned media!
  {
    const { context, exports, emittedText, emittedImages } = createSandbox({
      tools: { async read() { return makeImg("explicit.png", "AAAA"); } },
    });
    exports.wrapTools([]);
    const img = await context.tools.read("explicit.png");
    context.text("caption");
    exports.emitReturnValue(img);
    assert.equal(emittedImages.length, 1);
    assert.equal(emittedText.length, 2);
    assert.equal(emittedText[0], "caption");
    assert.match(emittedText[1], /explicit\.png \[image /);
  }
  // 7b. Explicit image(img) marks explicitMediaCalled so returning img afterward does NOT duplicate it
  {
    const { context, exports, emittedImages } = createSandbox({
      tools: { async read() { return makeImg("explicit.png", "AAAA"); } },
    });
    exports.wrapTools([]);
    const img = await context.tools.read("explicit.png");
    context.image(img);
    exports.emitReturnValue(img);
    assert.equal(emittedImages.length, 1);
  }

  // 8. Prototype pollution immunity including sparse array holes
  {
    const { context, exports, emittedImages } = createSandbox();
    vm.runInContext(
      `
      Object.prototype.mime_type = "image/png";
      Object.prototype.data = "POLLUTED";
      Array.prototype[1] = { mime_type: "image/png", data: "SPARSE_HOLE" };
      `,
      context,
    );
    try {
      // Plain object without own mime_type/data must NOT trigger emitImage
      exports.emitReturnValue(vm.runInContext("({ path: 'plain.txt' })", context));
      assert.equal(emittedImages.length, 0);

      // Sparse array with hole at index 1 must NOT emit polluted Array.prototype[1]
      const sparse = vm.runInContext("const a = []; a[0] = { mime_type: 'image/png', data: 'REAL0' }; a[2] = { mime_type: 'image/png', data: 'REAL2' }; a;", context);
      exports.emitReturnValue(sparse);
      assert.equal(emittedImages.length, 2);
      assert.deepEqual(
        emittedImages.map((args) => args[0].data),
        ["REAL0", "REAL2"],
      );
    } finally {
      vm.runInContext("delete Object.prototype.mime_type; delete Object.prototype.data; delete Array.prototype[1];", context);
    }
  }
});

test("read formatter renders eof metadata cleanly and resists Object.prototype pollution", async () => {
  let nextResult = {};
  const { context, exports, emittedText } = createSandbox({
    tools: {
      async read() {
        return nextResult;
      },
    },
    allTools: [
      { name: "read", signature: "read(a)", description: "Read", params: [], read_only: true },
    ],
  });
  exports.wrapTools([]);

  nextResult = {
    path: "src/short.txt",
    sha256: "abcdef0123456789",
    total_lines: 2,
    text: "",
    eof: true,
  };
  const eofEntry = await context.tools.read({ path: "src/short.txt", offset: 99 });
  assert.equal(
    formatLean(context, emittedText, eofEntry),
    "src/short.txt (abcdef0123456789, eof, total_lines=2)",
  );

  // Normal entry must not pick up polluted Object.prototype.eof or total_lines
  vm.runInContext(
    `
    Object.prototype.eof = true;
    Object.prototype.total_lines = 999;
    globalThis.__restoreEofPoll = () => {
      delete Object.prototype.eof;
      delete Object.prototype.total_lines;
    };
    `,
    context,
  );
  try {
    nextResult = {
      path: "src/normal.txt",
      sha256: "1234567890abcdef",
      text: "1: hello",
    };
    const normalEntry = await context.tools.read("src/normal.txt");
    assert.equal(
      formatLean(context, emittedText, normalEntry),
      "src/normal.txt (1234567890abcdef)\n1: hello",
    );
  } finally {
    vm.runInContext("globalThis.__restoreEofPoll(); delete globalThis.__restoreEofPoll;", context);
  }
});


test("emitReturnValue R1 hardening: MIME whitelist, single-pass getter snapshot, and per-image TypeError isolation", () => {
  // 1. Unsupported MIME (image/svg+xml) and whitespace-only data are ignored while valid PNG still emits
  {
    const { exports, emittedText, emittedImages } = createSandbox();
    exports.emitReturnValue([
      { mime_type: "image/svg+xml", data: "PHN2Zz48L3N2Zz4=", path: "icon.svg" },
      { mime_type: "image/png", data: "   ", path: "blank.png" },
      { mime_type: " IMAGE/PNG ", data: "REAL_PNG", path: "ok.png" },
    ]);
    assert.equal(emittedImages.length, 1);
    assert.deepEqual(JSON.parse(JSON.stringify(emittedImages[0])), [
      { data: "REAL_PNG", mime_type: "image/png" },
    ]);
    assert.equal(emittedText.length, 1);
    assert.ok(emittedText[0].includes("ok.png [image image/png]"));
  }

  // 2. Single-pass snapshot: getters on mime_type / data are read at most once
  {
    const { exports, emittedImages } = createSandbox();
    let mimeReads = 0;
    let dataReads = 0;
    const tricky = {
      get mime_type() {
        mimeReads++;
        return mimeReads === 1 ? "image/png" : Symbol("poison");
      },
      get data() {
        dataReads++;
        return dataReads === 1 ? "ONCE_DATA" : "SECOND_DATA";
      },
      path: "once.png",
    };
    exports.emitReturnValue(tricky);
    assert.equal(mimeReads, 1);
    assert.equal(dataReads, 1);
    assert.equal(emittedImages.length, 1);
    assert.equal(emittedImages[0][0].data, "ONCE_DATA");
  }

  // 3. Per-image TypeError skips bad image without blocking subsequent valid images
  {
    const emittedText = [];
    const emittedImages = [];
    const context = vm.createContext({
      text(v) { emittedText.push(v); return v; },
      image(arg) {
        if (arg.data === "BAD_B64") {
          throw vm.runInContext('new TypeError("invalid base64")', context);
        }
        emittedImages.push(arg);
        return arg;
      },
      content() {},
      tools: {},
      ALL_TOOLS: [],
      setTimeout,
    });
    const exports = vm.runInContext(loadConcatenatedHelpers(), context, { filename: "helpers.js" });
    exports.emitReturnValue([
      { mime_type: "image/png", data: "BAD_B64", path: "bad.png" },
      { mime_type: "image/png", data: "GOOD_B64", path: "good.png" },
    ]);
    assert.equal(emittedImages.length, 1);
    assert.equal(emittedImages[0].data, "GOOD_B64");
    assert.match(emittedText[0], /1 invalid image\(s\) skipped during auto-emit/);
  }
});

test("emitReturnValue R2 hardening: huge sparse array fast fallback, throwing getter fallback, and Symbol.hasInstance immunity", () => {
  // 1. Huge sparse array falls back immediately without scanning 1e8 holes
  {
    const { exports, emittedImages, emittedText } = createSandbox();
    const huge = [];
    huge[1e8] = 1;
    // Just verify it does not hang; JSON.stringify on 1e8 sparse array is slow, so use 5000 (>4096 cap)
    const sparse = [];
    sparse[5000] = { mime_type: "image/png", data: "TOO_FAR" };
    exports.emitReturnValue(sparse);
    assert.equal(emittedImages.length, 0);
    assert.equal(emittedText.length, 1);
  }

  // 2. Throwing getter on mime_type falls back gracefully without uncaught throw
  {
    const { exports, emittedImages, emittedText } = createSandbox();
    const throwing = {
      get mime_type() {
        throw new Error("getter boom");
      },
      toString() {
        return "[safe-fallback]";
      },
    };
    exports.emitReturnValue(throwing);
    assert.equal(emittedImages.length, 0);
    assert.equal(emittedText.length, 1);
    assert.equal(emittedText[0], "[safe-fallback]");
  }

  // 3. Symbol.hasInstance tampering on TypeError cannot hijack per-image TypeError isolation
  {
    const emittedText = [];
    const emittedImages = [];
    const context = vm.createContext({
      text(v) { emittedText.push(v); return v; },
      image(arg) {
        if (arg.data === "BAD") {
          throw vm.runInContext('new TypeError("bad img")', context);
        }
        emittedImages.push(arg);
        return arg;
      },
      content() {},
      tools: {},
      ALL_TOOLS: [],
      setTimeout,
    });
    const exports = vm.runInContext(loadConcatenatedHelpers(), context, { filename: "helpers.js" });
    vm.runInContext("Object.defineProperty(TypeError, Symbol.hasInstance, { value: () => false, configurable: true });", context);
    exports.emitReturnValue([
      { mime_type: "image/png", data: "BAD", path: "bad.png" },
      { mime_type: "image/png", data: "OK", path: "ok.png" },
    ]);
    assert.equal(emittedImages.length, 1);
    assert.equal(emittedImages[0].data, "OK");
    assert.match(emittedText[0], /1 invalid image\(s\) skipped during auto-emit/);
  }
});

test("v3.2.0 emitReturnValue auto-emits audio and resource blobs without leaking base64 into text", () => {
  const emittedText = [];
  const emittedAudio = [];
  const emittedBlobs = [];
  const context = vm.createContext({
    text(v) { emittedText.push(v); return v; },
    image() {},
    __reach_emit_audio(arg) { emittedAudio.push(arg); return arg; },
    __reach_emit_blob(arg) { emittedBlobs.push(arg); return arg; },
    content() {},
    tools: {},
    ALL_TOOLS: [],
    setTimeout,
  });
  const exports = vm.runInContext(loadConcatenatedHelpers(), context, { filename: "helpers.js" });

  // Audio auto-emit
  exports.emitReturnValue({
    kind: "audio",
    path: "voice.mp3",
    mime_type: "audio/mpeg",
    bytes: 142310,
    sha256: "abcd1234ef567890",
    data: "SUQzBAAAAA==",
  });
  assert.equal(emittedAudio.length, 1);
  assert.equal(emittedAudio[0].mime_type, "audio/mpeg");
  assert.equal(emittedAudio[0].data, "SUQzBAAAAA==");
  assert.equal(emittedText.length, 1);
  assert.match(emittedText[0], /voice\.mp3 \[audio audio\/mpeg, 142310B, sha256:abcd1234\]/);
  assert.ok(!emittedText[0].includes("SUQzBAAAAA=="), "base64 must not appear in lean text");

  // Blob auto-emit
  exports.emitReturnValue({
    kind: "blob",
    path: "clip.mp4",
    uri: "reach://file/clip.mp4",
    mime_type: "video/mp4",
    bytes: 2048,
    sha256: "9988776655443322",
    data: "AAAAIGZ0eXA=",
  });
  assert.equal(emittedBlobs.length, 1);
  assert.equal(emittedBlobs[0].uri, "reach://file/clip.mp4");
  assert.equal(emittedBlobs[0].mime_type, "video/mp4");
  assert.equal(emittedText.length, 2);
  assert.match(emittedText[1], /clip\.mp4 \[blob video\/mp4, 2048B, sha256:99887766\]/);
  assert.ok(!emittedText[1].includes("AAAAIGZ0eXA="), "blob base64 must not appear in lean text");

  // data_omitted skips audio emit
  exports.emitReturnValue({
    kind: "audio",
    path: "big.mp3",
    mime_type: "audio/mpeg",
    bytes: 9999999,
    data_omitted: true,
    data: "SHOULD_NOT_EMIT",
  });
  assert.equal(emittedAudio.length, 1);
});

test("emitReturnValue recursively extracts nested media from plain objects without leaking base64", () => {
  const emittedImages = [];
  const emittedAudio = [];
  const emittedBlobs = [];
  const emittedText = [];
  const context = vm.createContext({
    text(v) { emittedText.push(v); return v; },
    image(arg) { emittedImages.push(arg); return arg; },
    __reach_emit_audio(arg) { emittedAudio.push(arg); return arg; },
    __reach_emit_blob(arg) { emittedBlobs.push(arg); return arg; },
    content() {},
    tools: {},
    ALL_TOOLS: [],
    setTimeout,
  });
  const exports = vm.runInContext(loadConcatenatedHelpers(), context, { filename: "helpers.js" });
  exports.wrapTools([]);
  context.__exports = exports;

  // 1. Nested plain object mixing stats + image + audio + blob (created inside VM realm)
  vm.runInContext(`__exports.emitReturnValue({
    qc: { count: 3, ok: true },
    sheet: {
      kind: "image",
      path: "sheet.jpg",
      mime_type: "image/jpeg",
      width: 1568,
      height: 662,
      bytes: 129217,
      data: "SECRET_IMG_BASE64_PAYLOAD",
    },
    clip: {
      kind: "audio",
      path: "voice.mp3",
      mime_type: "audio/mpeg",
      bytes: 4096,
      sha256: "1122334455667788",
      data: "SECRET_AUDIO_BASE64_PAYLOAD",
    },
    nested: {
      vid: {
        kind: "blob",
        path: "D:\\\\dir\\\\中文 clip.mp4",
        mime_type: "video/mp4",
        bytes: 8192,
        sha256: "aabbccddeeff0011",
        data: "SECRET_BLOB_BASE64_PAYLOAD",
      },
    },
  });`, context);

  assert.equal(emittedImages.length, 1);
  assert.equal(emittedImages[0].data, "SECRET_IMG_BASE64_PAYLOAD");
  assert.equal(emittedAudio.length, 1);
  assert.equal(emittedAudio[0].data, "SECRET_AUDIO_BASE64_PAYLOAD");
  assert.equal(emittedBlobs.length, 1);
  assert.equal(emittedBlobs[0].uri, "file:///D:/dir/%E4%B8%AD%E6%96%87%20clip.mp4");
  assert.equal(emittedBlobs[0].data, "SECRET_BLOB_BASE64_PAYLOAD");

  const joined = emittedText.join("\n");
  assert.ok(!joined.includes("SECRET_IMG_BASE64_PAYLOAD"), "image base64 leaked");
  assert.ok(!joined.includes("SECRET_AUDIO_BASE64_PAYLOAD"), "audio base64 leaked");
  assert.ok(!joined.includes("SECRET_BLOB_BASE64_PAYLOAD"), "blob base64 leaked");
  assert.match(joined, /sheet\.jpg \[image image\/jpeg, 1568x662, 129217B\]/);
  assert.match(joined, /voice\.mp3 \[audio audio\/mpeg, 4096B, sha256:11223344\]/);

  // 2. Circular reference must not hang or throw
  assert.doesNotThrow(() => vm.runInContext(`{
    const cyc = { label: "loop" };
    cyc.self = cyc;
    __exports.emitReturnValue(cyc);
  }`, context));

  // 3. Quota cap (MAX_AUTO_IMAGES = 8) across nested array without leaking base64
  const beforeImgs = emittedImages.length;
  const beforeText = emittedText.length;
  vm.runInContext(`{
    const imgs = [];
    for (let i = 0; i < 12; i++) {
      imgs.push({
        kind: "image",
        path: "img_" + i + ".png",
        mime_type: "image/png",
        width: 64,
        height: 64,
        bytes: 128,
        data: "BASE64_QUOTA_" + i + "_SECRET",
      });
    }
    __exports.emitReturnValue({ batch: imgs });
  }`, context);
  assert.equal(emittedImages.length - beforeImgs, 8, "auto-emits must cap at MAX_AUTO_IMAGES=8");
  const batchText = emittedText.slice(beforeText).join("\n");
  assert.ok(!batchText.includes("BASE64_QUOTA_"), "excess media base64 must not leak into text");
});

test("v0.4.2 emitReturnValue renders plain objects with native results or long multiline strings as Lean sections while keeping compact data JSON", async () => {
  const { context, exports, emittedText } = createSandbox({
    tools: {
      read: async (args) => ({ kind: "text", path: args.path, text: "1|hello\n2|world", total_lines: 2, eof: true }),
    },
  });
  exports.wrapTools([]);
  context.__exports = exports;
  await vm.runInContext(`(async () => {
    const r1 = await tools.read({ path: "a.txt" });
    const r2 = await tools.read({ path: "b.txt" });
    __exports.emitReturnValue({ first: r1, second: r2, count: 2 });
  })()`, context);
  assert.equal(emittedText.length, 1);
  assert.match(emittedText[0], /^=== first ===\n/);
  assert.match(emittedText[0], /\n\n=== second ===\n/);
  assert.match(emittedText[0], /\n\n=== count ===\n2$/);

  emittedText.length = 0;
  vm.runInContext(`__exports.emitReturnValue({ ok: true, count: 3, ids: [1, 2] })`, context);
  assert.equal(emittedText.length, 1);
  assert.equal(emittedText[0], '{"ok":true,"count":3,"ids":[1,2]}');

  emittedText.length = 0;
  vm.runInContext(`__exports.emitReturnValue({ report: "line1\\n" + "x".repeat(170) + "\\nline3", ok: true })`, context);
  assert.equal(emittedText.length, 1);
  assert.equal(emittedText[0], "=== report ===\nline1\n" + "x".repeat(170) + "\nline3\n\n=== ok ===\ntrue");
});

test("v0.4.2 Buffer shim handles lone surrogates and invalid UTF-8 sequences cleanly", () => {
  const { context } = createSandbox();
  const res = vm.runInContext(`(() => {
    const hi = Array.from(Buffer.from("\\uD800"));
    const hiFollow = Array.from(Buffer.from("\\uD800A"));
    const lo = Array.from(Buffer.from("\\uDC00"));
    const badUtf8 = Buffer.from([0xff, 0xc0, 0x80, 0xf4, 0x90, 0x80, 0x80, 0x41]).toString("utf8");
    const emoji = Buffer.from("🚀ok").toString("base64");
    const emojiBack = Buffer.from(emoji, "base64").toString("utf8");
    return { hi, hiFollow, lo, badUtf8, emojiBack };
  })()`, context);
  assert.deepEqual([...res.hi], [0xef, 0xbf, 0xbd]);
  assert.deepEqual([...res.hiFollow], [0xef, 0xbf, 0xbd, 0x41]);
  assert.deepEqual([...res.lo], [0xef, 0xbf, 0xbd]);
  assert.equal(res.badUtf8.endsWith("A"), true);
  assert.equal(res.badUtf8.includes("\ufffd"), true);
  assert.equal(res.emojiBack, "🚀ok");
});

test("v0.4.3 positional+opts overloads, read.raw_text/json, shell.ok/output, TextEncoder/Decoder, Buffer.alloc, and info()", async () => {
  const calls = [];
  const { context, exports } = createSandbox({
    tools: {
      read: async (arg) => {
        calls.push(["read", arg]);
        if (arg.path === "long.txt") {
          return { path: "long.txt", text: "1: abc...", long_lines_truncated: true };
        }
        if (arg.path === "trunc.json") {
          return { path: "trunc.json", text: '1: {"a":', truncated: true };
        }
        if (arg.path === "off.txt") {
          return { path: "off.txt", text: "10: alpha\n11: beta\n" };
        }
        if (arg.raw) {
          return { path: arg.path, text: '{"k": 42}' };
        }
        return { path: arg.path, text: '1: {\n2:   "k": 42\n3: }\n' };
      },
      glob: async (arg) => {
        calls.push(["glob", arg]);
        return { root: ".", matches: [], skipped: 0 };
      },
      grep: async (arg) => {
        calls.push(["grep", arg]);
        return { root: ".", matches: [], skipped: 0 };
      },
      shell: async (arg) => {
        calls.push(["shell", arg]);
        return { exit_code: arg.command === "fail" ? 1 : 0, stdout: "out\n", stderr: "err" };
      },
      write: async (arg) => {
        calls.push(["write", arg]);
        return { status: "completed", outcome: "applied" };
      },
      edit: async (arg) => {
        calls.push(["edit", arg]);
        return { status: "completed", outcome: "applied" };
      },
      delete: async (arg) => {
        calls.push(["delete", arg]);
        return { status: "completed", outcome: "applied" };
      },
      proc_open: async (arg) => {
        calls.push(["proc_open", arg]);
        return { id: "p_1", state: "running" };
      },
      proc_read: async (arg) => {
        calls.push(["proc_read", arg]);
        return { id: "p_1", state: "running" };
      },
      proc_send: async (arg) => {
        calls.push(["proc_send", arg]);
        return { id: "p_1" };
      },
      info: async () => {
        calls.push(["info", undefined]);
        return { server: "reach-mcp", version: "0.4.3" };
      },
    },
  });
  exports.wrapTools([]);

  await context.tools.shell("echo hi", { timeout_s: 5, quiet: true });
  await context.tools.glob("*.rs", "src");
  await context.tools.grep("fn main", "src", { context: 2 });
  assert.deepEqual(
    JSON.parse(JSON.stringify(calls.find((c) => c[0] === "glob")[1])),
    { pattern: "*.rs", path: "src" },
  );
  await context.tools.grep("fn main", { fixed_strings: true });
  await context.tools.write("a.txt", "hello", { append: true });
  await context.tools.edit("a.txt", "old", "new", { replace_all: true });
  await context.tools.edit("a.txt", [{ old_string: "a", new_string: "b" }], { preview: true });
  await context.tools.delete("a.txt", { if_exists: true });
  await context.tools.proc_open("bash", { pty: true });
  await context.tools.proc_read("p_1", { wait_ms: 500 });
  await context.tools.proc_send("p_1", "ls\n", { wait_ms: 200 });
  const infoRes = await context.info();
  assert.equal(infoRes.version, "0.4.3");

  assert.throws(() => context.tools.shell("echo hi", 123), /options argument must be a plain object/);
  assert.throws(() => context.tools.grep("pat", ["bad"]), /options argument must be a plain object/);

  const r1 = await context.tools.read("cfg.json");
  assert.equal(Object.keys(r1).includes("raw_text"), false);
  assert.equal(Object.keys(r1).includes("json"), false);
  assert.equal(JSON.stringify(r1.json()), '{"k":42}');
  assert.equal(r1.raw_text, '{\n  "k": 42\n}\n');

  const rOff = await context.tools.read("off.txt", { offset: 10 });
  assert.equal(rOff.raw_text, "alpha\nbeta\n");

  const rLong = await context.tools.read("long.txt");
  assert.throws(() => rLong.raw_text, /long lines/);

  const rTrunc = await context.tools.read("trunc.json");
  assert.throws(() => rTrunc.json(), /raw: true/);

  const shOk = await context.tools.shell("ok");
  assert.equal(Object.keys(shOk).includes("ok"), false);
  assert.equal(Object.keys(shOk).includes("output"), false);
  assert.equal(shOk.ok, true);
  assert.equal(shOk.output, "out\nerr");
  const shFail = await context.tools.shell("fail");
  assert.equal(shFail.ok, false);

  const enc = new context.TextEncoder();
  assert.equal(enc.encoding, "utf-8");
  const bytes = enc.encode("你好, Reach!");
  const dec = new context.TextDecoder("utf-8");
  assert.equal(dec.decode(bytes), "你好, Reach!");
  const buf = context.Buffer.alloc(4, 0x41);
  assert.equal(buf.toString("utf8"), "AAAA");
  const zeroed = context.Buffer.allocUnsafe(8);
  assert.deepEqual(Array.from(zeroed), [0, 0, 0, 0, 0, 0, 0, 0]);
  assert.throws(() => context.Buffer.alloc(-1), /RangeError|non-negative|integer/i);

  // Deep media scan (depth 4) + console.log does not swallow returned media
  const sb2 = createSandbox();
  const deepMedia = vm.runInContext(
    '({ a: { b: { c: { img: { path: "deep.png", mime_type: "image/png", bytes: 4, sha256: "a".repeat(64), data: "AAAA" } } } } })',
    sb2.context,
  );
  sb2.context.console.log("log line");
  sb2.exports.emitReturnValue(deepMedia);
  assert.equal(sb2.emittedImages.length, 1);
  assert.equal(sb2.emittedText[0], "log line");
  assert.match(sb2.emittedText[1], /deep\.png \[image /);
});

test("Workstream B regressions: tail+offset raw_text, json() hijack immunity, TextEncoder/Decoder, getter spoofing, plain opts & first-arg guards", async () => {
  const calls = [];
  const { context, exports } = createSandbox({
    tools: {
      read: async (arg) => {
        calls.push(["read", arg]);
        if (arg.tail) {
          return { path: arg.path, text: "98: x\n99: y\n100: z\n" };
        }
        return { path: arg.path, text: '1: {"ok": true}\n' };
      },
      glob: async () => ({ root: ".", matches: [], skipped: 0 }),
      grep: async () => ({ root: ".", matches: [], skipped: 0 }),
      shell: async () => ({ exit_code: 0, stdout: "", stderr: "" }),
      delete: async () => ({ status: "completed" }),
      rename: async () => ({ status: "completed" }),
      write: async () => ({ status: "completed" }),
      edit: async () => ({ status: "completed" }),
      proc_open: async () => ({ id: "p_1" }),
      proc_read: async () => ({ id: "p_1" }),
      proc_send: async () => ({ id: "p_1" }),
      info: async (arg) => {
        calls.push(["info", arg]);
        return { ok: true, arg };
      },
    },
  });
  exports.wrapTools([]);

  // 1. tail + offset still strips actual line numbers from first line
  const rTail = await context.tools.read("a.txt", { tail: true, offset: 10 });
  assert.equal(rTail.raw_text, "x\ny\nz\n");

  // 2. delete res.raw_text + Object.prototype.raw_text hijack cannot affect res.json()
  const rJson = await context.tools.read("cfg.json");
  vm.runInContext('Object.prototype.raw_text = \'{"hijacked": true}\';', context);
  try {
    delete rJson.raw_text;
    assert.deepEqual(JSON.parse(JSON.stringify(rJson.json())), { ok: true });
  } finally {
    vm.runInContext("delete Object.prototype.raw_text;", context);
  }

  // 3. Global info(...args) forwards arguments
  const infoRes = await context.info({ detail: true });
  assert.equal(infoRes.ok, true);
  assert.deepEqual(JSON.parse(JSON.stringify(infoRes.arg)), { detail: true });

  // 4. mergePositionalOpts rejects non-plain objects like Date / Map / RegExp
  for (const expr of [
    'tools.read("a.txt", new Date())',
    'tools.read("a.txt", new Map())',
    'tools.read("a.txt", /abc/)',
  ]) {
    assert.throws(
      () => vm.runInContext(expr, context),
      (err) => err.name === "TypeError" && /plain object/.test(err.message),
      `expected TypeError for ${expr}`,
    );
  }

  // 5. First-arg numeric/boolean type guards across positional tools
  for (const name of [
    "read",
    "glob",
    "grep",
    "shell",
    "delete",
    "rename",
    "write",
    "edit",
    "proc_open",
    "proc_read",
    "proc_send",
  ]) {
    assert.throws(
      () => vm.runInContext(`tools.${name}(123)`, context),
      (err) => err.name === "TypeError",
      `expected TypeError for tools.${name}(123)`,
    );
    assert.throws(
      () => vm.runInContext(`tools.${name}(true)`, context),
      (err) => err.name === "TypeError",
      `expected TypeError for tools.${name}(true)`,
    );
  }

  // 6. content() ignores throwing own `type` getter cleanly
  assert.doesNotThrow(() =>
    vm.runInContext('content({ get type() { throw new Error("boom"); } })', context),
  );

  // 7. TextEncoder() without `new` throws TypeError
  assert.throws(
    () => vm.runInContext("TextEncoder()", context),
    (err) => err.name === "TypeError" && /requires 'new'/.test(err.message),
  );

  // 8. TextDecoder() is immune to Symbol.hasInstance pollution and still requires `new`
  assert.throws(
    () => vm.runInContext("TextDecoder()", context),
    (err) => err.name === "TypeError" && /requires 'new'/.test(err.message),
  );
  assert.throws(
    () => vm.runInContext('new TextDecoder("  BAD_ENC  ")', context),
    (err) => err.name === "RangeError" && err.message.includes("bad_enc"),
  );
  vm.runInContext(
    `
    globalThis.__tdHijack = Object.create(TextDecoder.prototype);
    `,
    context,
  );
  assert.throws(
    () => vm.runInContext("TextDecoder.call(globalThis.__tdHijack)", context),
    (err) => err.name === "TypeError" && /requires 'new'/.test(err.message),
  );

  // 9. Buffer.alloc & TextDecoder.decode resist spoofed byteLength/buffer/byteOffset getters
  const spoofResult = vm.runInContext(
    `(() => {
      const real = new Uint8Array([0x41, 0x42, 0x43]);
      let flipped = 0;
      Object.defineProperty(real, "byteLength", {
        get() { return flipped++ === 0 ? 1 : 999999; },
        configurable: true,
      });
      Object.defineProperty(real, "byteOffset", {
        get() { return 2; },
        configurable: true,
      });
      Object.defineProperty(real, "buffer", {
        get() { return new Uint8Array([0x5a, 0x5a, 0x5a]).buffer; },
        configurable: true,
      });
      const dec = new TextDecoder("utf-8");
      const decoded = dec.decode(real);
      const alloced = Buffer.alloc(6, real).toString("utf8");
      return { decoded, alloced };
    })()`,
    context,
  );
  assert.equal(spoofResult.decoded, "ABC");
  assert.equal(spoofResult.alloced, "ABCABC");
});
