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
  "03_format.js",
  "03_tools.js",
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
        js_engine: "quickjs",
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
    "reach-mcp 2.0.0 (linux, shell=bash)\ncwd=/repo\nprincipal=alice scopes=[read, write]\npath_mode=deny roots=[/repo]\nprompt=code surface=split js=quickjs pty=true\npty_backend=portable-pty (available=true)",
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
