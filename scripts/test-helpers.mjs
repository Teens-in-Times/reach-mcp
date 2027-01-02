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

function loadConcatenatedHelpers() {
  return MODULE_FILES.map((name) => fs.readFileSync(path.join(JS_DIR, name), "utf8")).join("\n");
}

function formatLean(context, emittedText, val) {
  const before = emittedText.length;
  context.text(val);
  assert.equal(emittedText.length, before + 1);
  return emittedText.pop();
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

test("wrapTools uses injected mutatingOrExecTools, supports cd/cwd scoping without inDir, and suggests aliases", () => {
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

  // v0.4.6: `ls` transparently forwards to `read` / `glob` when `read` is available
  assert.equal(typeof vm.runInContext("tools.ls", context), "function");

  // inDir is removed; cell-local cd() + per-call cwd handle scoping cleanly
  assert.equal(vm.runInContext("typeof inDir", context), "undefined");
  vm.runInContext('cd("/repo"); tools.read("src/main.rs")', context);
  vm.runInContext('cd("./sub/"); tools.glob("*.rs")', context);
  vm.runInContext('tools.grep({ pattern: "foo", cwd: "/abs/other" })', context);
  vm.runInContext('tools.grep({ pattern: "bar", dir: "nested" })', context);

  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [
    ["read", { path: "src/main.rs", cwd: "/repo" }],
    ["glob", { pattern: "*.rs", cwd: "/repo/sub/" }],
    ["grep", { pattern: "foo", cwd: "/abs/other" }],
    ["grep", { pattern: "bar", dir: "nested", cwd: "/repo/sub/" }],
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
  exports.wrapTools(["shell", "write", "edit", "delete", "proc_open", "proc_send", "recover"]);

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
    '[shell exit 0 truncated]\nhead\n\n[shell spill: load("_out_1")]',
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


test("cd preserves explicit cwd and dir when passed together and shell defaults stdout/stderr", async () => {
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
  vm.runInContext('cd("/repo"); tools.grep({ pattern: "x", cwd: "/explicit", dir: "sub" })', context);
  assert.deepEqual(JSON.parse(JSON.stringify(calls)), [
    ["grep", { pattern: "x", cwd: "/explicit", dir: "sub" }],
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

test("help(name) includes Example for all 13 tools and mkdir/removed aliases give friendly guidance under prototype pollution", async () => {
  const toolNames = [
    "read", "glob", "grep", "write", "edit", "delete",
    "shell", "proc_open", "proc_read", "proc_send", "transfer", "recover", "info",
  ];
  const allTools = toolNames.map((name) => ({
    name,
    signature: `${name}(a)`,
    description: `Desc ${name}`,
    params: [],
    cold: name === "transfer" || name === "recover" || name === "info",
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
  assert.match(context.tools.help("transfer"), /tools\.transfer\("download_ticket"/);

  // Removed v0.4 tools give actionable migration hints.
  assert.throws(() => context.tools.git, /tools\.shell/);
  assert.throws(() => context.tools.apply_patch, /tools\.edit/);
  assert.throws(() => context.tools.rename, /tools\.shell/);

  // Verify cold-tool positional shorthands (transfer, recover) under prototype pollution.
  const coldCalls = [];
  const coldSb = createSandbox({
    tools: {
      async transfer(a) { coldCalls.push(["transfer", a]); return {}; },
      async recover(a) { coldCalls.push(["recover", a]); return {}; },
    },
    allTools,
  });
  coldSb.exports.wrapTools(["transfer", "recover"]);
  vm.runInContext('Object.prototype.ticket = "POISON"; Object.prototype.path = "POISON";', coldSb.context);
  try {
    await vm.runInContext('tools.transfer("download_ticket", "out.zip", { ttl_s: 120 })', coldSb.context);
    await vm.runInContext('tools.transfer("revoke", "rt_123")', coldSb.context);
    await vm.runInContext('tools.recover("abc123", { restore: true })', coldSb.context);
    assert.deepEqual(JSON.parse(JSON.stringify(coldCalls)), [
      ["transfer", { action: "download_ticket", path: "out.zip", ttl_s: 120 }],
      ["transfer", { action: "revoke", ticket: "rt_123" }],
      ["recover", { id: "abc123", restore: true }],
    ]);
  } finally {
    vm.runInContext('delete Object.prototype.ticket; delete Object.prototype.path;', coldSb.context);
  }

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

test("v0.4.4 stdlib and ergonomics regressions: UNC/drive paths, URLSearchParams, URL, FileEntry.lines, ShellRes.json", async () => {
  const { context, exports } = createSandbox({
    tools: {
      read: async () => ({ text: "1: alpha\n2: beta\n" }),
      shell: async (arg) => {
        if (arg && arg.command === "trunc") {
          return {
            exit_code: 0,
            truncated: true,
            spill_key: "spill_1",
            stdout: '{"partial":',
            stderr: "",
          };
        }
        if (arg && arg.command === "valid_trunc") {
          return {
            exit_code: 0,
            truncated: true,
            spill_key: "spill_2",
            stdout: '{"ok":true}',
            stderr: "",
          };
        }
        return { exit_code: 0, stdout: '{"k":1}', stderr: "" };
      },
    },
    allTools: [
      { name: "read", signature: "read(p)", description: "Read", read_only: true },
      { name: "shell", signature: "shell(c)", description: "Shell", read_only: false },
    ],
    platform: "win32",
  });
  exports.wrapTools(["shell"]);
  context.load = (key) => {
    if (key === "spill_1") return '{"recovered":true}\n--- stderr ---\nwarning line\n';
    if (key === "spill_2") return "NOT_JSON_AT_ALL";
    return null;
  };

  // 1. Windows UNC paths and drive-relative paths
  assert.equal(vm.runInContext('path.normalize("//server/share/dir/../file.txt")', context), "//server/share/file.txt");
  assert.equal(vm.runInContext('path.isAbsolute("//server/share/dir")', context), true);
  assert.equal(vm.runInContext('path.join("\\\\\\\\server\\\\share", "a", "b")', context), "//server/share/a/b");
  assert.equal(vm.runInContext('path.dirname("//server/share/a/b")', context), "//server/share/a");
  assert.equal(vm.runInContext('path.basename("//server/share/a/b")', context), "b");
  assert.equal(vm.runInContext('path.normalize("C:foo/../bar")', context), "C:bar");
  assert.equal(vm.runInContext('path.normalize("C:/a/../b")', context), "C:/b");

  // 2. URLSearchParams iterators and getAll() return normal Arrays / iterators
  const uspRes = vm.runInContext(
    `(() => {
      const p = new URLSearchParams("a=1&b=2&a=3");
      return {
        entries: Array.from(p.entries()),
        spread: [...p],
        keys: [...p.keys()],
        values: [...p.values()],
        mapped: p.getAll("a").map((x) => x + "!"),
      };
    })()`,
    context,
  );
  assert.equal(JSON.stringify(uspRes.entries), JSON.stringify([["a", "1"], ["b", "2"], ["a", "3"]]));
  assert.equal(JSON.stringify(uspRes.spread), JSON.stringify([["a", "1"], ["b", "2"], ["a", "3"]]));
  assert.equal(JSON.stringify(uspRes.keys), JSON.stringify(["a", "b", "a"]));
  assert.equal(JSON.stringify(uspRes.values), JSON.stringify(["1", "2", "3"]));
  assert.equal(JSON.stringify(uspRes.mapped), JSON.stringify(["1!", "3!"]));

  // 3. URL relative resolution, IPv6 validation, and search setter
  assert.equal(vm.runInContext('new URL("b/c", "https://example.com/a/").href', context), "https://example.com/a/b/c");
  assert.equal(vm.runInContext('new URL("../e", "https://example.com/a/d/").href', context), "https://example.com/a/e");
  assert.equal(vm.runInContext('new URL("?q=2", "https://example.com/a/b?q=1").href', context), "https://example.com/a/b?q=2");
  assert.equal(vm.runInContext('new URL("#h", "https://example.com/a/b?q=1").href', context), "https://example.com/a/b?q=1#h");
  assert.throws(
    () => vm.runInContext('new URL("http://[::1/p")', context),
    (err) => err.name === "TypeError",
  );
  const urlSearchUpdated = vm.runInContext(
    `(() => {
      const u = new URL("https://example.com/a?x=1");
      u.search = "?y=2&z=3";
      return { search: u.search, href: u.href, y: u.searchParams.get("y") };
    })()`,
    context,
  );
  assert.equal(
    JSON.stringify(urlSearchUpdated),
    JSON.stringify({ search: "?y=2&z=3", href: "https://example.com/a?y=2&z=3", y: "2" }),
  );

  // 4. FileEntry.lines returns normal Array with map/filter/iterator
  const readLines = await vm.runInContext(
    `(async () => {
      const r = await tools.read("foo.txt");
      return {
        isArr: r.lines instanceof Array,
        mapped: r.lines.map((l) => l.toUpperCase()),
        spread: [...r.lines],
        keys: Object.keys(r),
      };
    })()`,
    context,
  );
  assert.equal(readLines.isArr, true);
  assert.equal(JSON.stringify(readLines.mapped), JSON.stringify(["ALPHA", "BETA"]));
  assert.equal(JSON.stringify(readLines.spread), JSON.stringify(["alpha", "beta"]));
  assert.equal(JSON.stringify(readLines.keys), JSON.stringify(["text"]));

  // 5. ShellRes.json() tries stdout first, then falls back to spill_key with stderr stripped
  const shellJson = await vm.runInContext(
    `(async () => {
      const a = await tools.shell("valid_trunc");
      const b = await tools.shell("trunc");
      return { a: a.json(), b: b.json() };
    })()`,
    context,
  );
  assert.equal(JSON.stringify(shellJson.a), JSON.stringify({ ok: true }));
  assert.equal(JSON.stringify(shellJson.b), JSON.stringify({ recovered: true }));
});

test("v0.4.4 R2 regressions: URL relPath/file/empty, URLSearchParams forEach/sort/size, ShellRes.json lastIndexOf, tools.SH", async () => {
  const { context, exports } = createSandbox({
    tools: {
      shell: async () => ({
        exit_code: 0,
        truncated: true,
        spill_key: "sp_multi",
        stdout: '{"msg":"hi\\n--- stderr ---\\n',
        stderr: "",
      }),
    },
    allTools: [
      { name: "shell", signature: "shell(c)", description: "Shell", read_only: false },
    ],
  });
  exports.wrapTools(["shell"]);
  context.load = () => '{"msg":"hi\\n--- stderr ---\\ninner"}\n--- stderr ---\ntrailing warning\n';

  // 1. Relative URL query/hash/file/empty
  assert.equal(
    vm.runInContext('new URL("p?q=1/../../x", "https://example.com/a/b").href', context),
    "https://example.com/a/p?q=1%2F..%2F..%2Fx",
  );
  assert.equal(
    vm.runInContext('new URL("p?q=1/../../x", "https://example.com/a/b").searchParams.get("q")', context),
    "1/../../x",
  );
  assert.equal(
    vm.runInContext('new URL("page#a/../b", "https://example.com/a/b").href', context),
    "https://example.com/a/page#a/../b",
  );
  assert.equal(
    vm.runInContext('new URL("foo", "file:///a/b").href', context),
    "file:///a/foo",
  );
  assert.equal(
    vm.runInContext('new URL("/x", "file:///a/b").href', context),
    "file:///x",
  );
  assert.equal(
    vm.runInContext('new URL("", "https://example.com/a/b?q=1#frag").href', context),
    "https://example.com/a/b?q=1",
  );

  // 2. URLSearchParams forEach, sort (stable), size
  const usp = vm.runInContext(
    `(() => {
      const p = new URLSearchParams("z=1&a=2&m=3&a=4");
      const seen = [];
      const ctx = { tag: "t" };
      p.forEach(function (v, k, self) {
        seen.push(this.tag + ":" + k + "=" + v + ":" + (self === p));
      }, ctx);
      p.sort();
      return {
        size: p.size,
        seen,
        sorted: p.toString(),
      };
    })()`,
    context,
  );
  assert.equal(usp.size, 4);
  assert.equal(
    JSON.stringify(usp.seen),
    JSON.stringify(["t:z=1:true", "t:a=2:true", "t:m=3:true", "t:a=4:true"]),
  );
  assert.equal(usp.sorted, "a=2&a=4&m=3&z=1");

  // 3. ShellRes.json() uses lastIndexOf for stderr marker & tools.SH is case-insensitive
  const shRes = await vm.runInContext(
    `(async () => {
      const a = await tools.SH("cmd");
      const b = await tools.Sh("cmd");
      return { a: a.json(), b: b.json(), same: tools.sh === tools.SH };
    })()`,
    context,
  );
  assert.equal(shRes.same, true);
  assert.equal(JSON.stringify(shRes.a), JSON.stringify({ msg: "hi\n--- stderr ---\ninner" }));
  assert.equal(JSON.stringify(shRes.b), JSON.stringify({ msg: "hi\n--- stderr ---\ninner" }));
});

test("v0.4.4 R4 regressions: URL pure-POSIX //a/../b normalize and dynamic port/hostname/host", () => {
  const { context } = createSandbox();

  // 1. Leading // dot-segment normalization (must not trigger UNC path parsing)
  assert.equal(vm.runInContext('new URL("http://example.com//a/../b").href', context), "http://example.com//b");
  assert.equal(vm.runInContext('new URL("/a/../b", "https://example.com/x/y").href', context), "https://example.com/b");
  assert.equal(vm.runInContext('new URL("file:///a/../b").href', context), "file:///b");

  // 2. Dynamic port / hostname / host accessors
  const res = vm.runInContext(
    `(() => {
      const u = new URL("https://example.com:8443/a");
      u.port = "";
      const afterClear = { port: u.port, host: u.host, href: u.href };
      u.port = "8080";
      const after8080 = { port: u.port, host: u.host, href: u.href };
      u.port = "443";
      const afterDefault = { port: u.port, host: u.host, href: u.href };
      u.hostname = "api.example.com";
      u.port = "9000";
      const afterHostname = { hostname: u.hostname, host: u.host, href: u.href };
      u.host = "[::1]:443";
      const afterIpv6Default = { hostname: u.hostname, port: u.port, host: u.host, href: u.href };
      return { afterClear, after8080, afterDefault, afterHostname, afterIpv6Default };
    })()`,
    context,
  );
  assert.equal(JSON.stringify(res.afterClear), JSON.stringify({ port: "", host: "example.com", href: "https://example.com/a" }));
  assert.equal(JSON.stringify(res.after8080), JSON.stringify({ port: "8080", host: "example.com:8080", href: "https://example.com:8080/a" }));
  assert.equal(JSON.stringify(res.afterDefault), JSON.stringify({ port: "", host: "example.com", href: "https://example.com/a" }));
  assert.equal(JSON.stringify(res.afterHostname), JSON.stringify({ hostname: "api.example.com", host: "api.example.com:9000", href: "https://api.example.com:9000/a" }));
  assert.equal(JSON.stringify(res.afterIpv6Default), JSON.stringify({ hostname: "[::1]", port: "", host: "[::1]", href: "https://[::1]/a" }));
});


test("R3 URL dot-segments, userinfo, default ports, and ShellRes.json stderr marker", async () => {
  const { context, exports } = createSandbox({
    tools: {
      shell: async () => ({
        exit_code: 0,
        stdout: "",
        stderr: "warn\n--- stderr ---\nmore",
        truncated: true,
        spill_key: "_out_r3",
      }),
    },
    allTools: [{ name: "shell", description: "run", signature: "shell(cmd)", read_only: false }],
  });
  exports.wrapTools([]);
  context.load = (k) => {
    if (k === "_out_r3") {
      return '{"ok":true}\n--- stderr ---\nwarn\n--- stderr ---\nmore';
    }
    return undefined;
  };
  const urls = vm.runInContext(
    `({
      rootRel: new URL("/a/../b", "https://example.com/x/y").href,
      absDot: new URL("https://example.com/a/../b").href,
      absTrail: new URL("https://example.com/a/b/..").href,
      userinfoHref: new URL("foo", "https://user:pass@example.com/a/b").href,
      userinfoOrigin: new URL("foo", "https://user:pass@example.com/a/b").origin,
      httpsPortHref: new URL("https://example.com:443/a").href,
      httpsPort: new URL("https://example.com:443/a").port,
      httpPortHref: new URL("http://example.com:80/a").href,
      httpPort: new URL("http://example.com:80/a").port,
    })`,
    context,
  );
  assert.equal(urls.rootRel, "https://example.com/b");
  assert.equal(urls.absDot, "https://example.com/b");
  assert.equal(urls.absTrail, "https://example.com/a/");
  assert.equal(urls.userinfoHref, "https://user:pass@example.com/a/foo");
  assert.equal(urls.userinfoOrigin, "https://example.com");
  assert.equal(urls.httpsPortHref, "https://example.com/a");
  assert.equal(urls.httpsPort, "");
  assert.equal(urls.httpPortHref, "http://example.com/a");
  assert.equal(urls.httpPort, "");

  const shJson = await vm.runInContext(
    `(async () => (await tools.shell("cmd")).json())()`,
    context,
  );
  assert.equal(JSON.stringify(shJson), JSON.stringify({ ok: true }));
});

test("v0.4.4 R5 regressions: URL port/hostname/origin/pathname/href, URLSearchParams has/delete value, file:// drive, and ok getter", async () => {
  const { context, exports } = createSandbox({
    tools: {
      write: async (a) => (a.fail ? { success: false, path: "x" } : { success: true, path: "x" }),
    },
    allTools: [{ name: "write", description: "write", signature: "write(a)", read_only: false }],
  });
  exports.wrapTools([]);

  const res = vm.runInContext(
    `(() => {
      const u = new URL("https://example.com:8443/x");
      u.port = "abc";
      const afterAbc = u.port;
      u.port = "65536";
      const afterOver = u.port;
      u.port = "-1";
      const afterNeg = u.port;
      u.port = "8080foo";
      const afterJunk = u.port;
      u.port = "000";
      const afterZeros = u.port;
      u.port = "00443";
      const afterDefPadded = u.port;
      u.hostname = "evil.com:9090";
      u.hostname = "evil.com/path";
      const afterBadHost = u.hostname;
      u.hostname = "[::1]";
      u.port = "9000";
      const ipv6Origin = u.origin;
      u.pathname = "foo";
      const pathNoSlash = u.href;
      u.pathname = "/a/../b";
      const pathNorm = u.pathname;
      u.href = "ws://other.test:80/sock?k=1#h";
      const afterHref = {
        protocol: u.protocol,
        hostname: u.hostname,
        port: u.port,
        host: u.host,
        origin: u.origin,
        pathname: u.pathname,
        search: u.search,
        hash: u.hash,
        href: u.href,
      };
      const fileWin = new URL("file://C:/a/../b");
      const usp = new URLSearchParams("a=1&a=2&b=3");
      const hasA1 = usp.has("a", "1");
      const hasA3 = usp.has("a", "3");
      const hasA = usp.has("a");
      usp.delete("a", "1");
      const afterDelA1 = usp.toString();
      usp.delete("a");
      const afterDelA = usp.toString();
      return {
        afterAbc,
        afterOver,
        afterNeg,
        afterJunk,
        afterZeros,
        afterDefPadded,
        afterBadHost,
        ipv6Origin,
        pathNoSlash,
        pathNorm,
        afterHref,
        fileWin: { href: fileWin.href, host: fileWin.host, pathname: fileWin.pathname, origin: fileWin.origin },
        hasA1,
        hasA3,
        hasA,
        afterDelA1,
        afterDelA,
      };
    })()`,
    context,
  );
  assert.equal(res.afterAbc, "8443");
  assert.equal(res.afterOver, "8443");
  assert.equal(res.afterNeg, "8443");
  assert.equal(res.afterJunk, "8443");
  assert.equal(res.afterZeros, "0");
  assert.equal(res.afterDefPadded, "");
  assert.equal(res.afterBadHost, "example.com");
  assert.equal(res.ipv6Origin, "https://[::1]:9000");
  assert.equal(res.pathNoSlash, "https://[::1]:9000/foo");
  assert.equal(res.pathNorm, "/b");
  assert.equal(
    JSON.stringify(res.afterHref),
    JSON.stringify({
      protocol: "ws:",
      hostname: "other.test",
      port: "",
      host: "other.test",
      origin: "ws://other.test",
      pathname: "/sock",
      search: "?k=1",
      hash: "#h",
      href: "ws://other.test/sock?k=1#h",
    }),
  );
  assert.equal(
    JSON.stringify(res.fileWin),
    JSON.stringify({ href: "file:///C:/b", host: "", pathname: "/C:/b", origin: "null" }),
  );
  assert.equal(res.hasA1, true);
  assert.equal(res.hasA3, false);
  assert.equal(res.hasA, true);
  assert.equal(res.afterDelA1, "a=2&b=3");
  assert.equal(res.afterDelA, "b=3");

  const mutRes = await vm.runInContext(
    `(async () => ({
      bad: (await tools.write({ fail: true })).ok,
      good: (await tools.write({ fail: false })).ok,
    }))()`,
    context,
  );
  assert.equal(mutRes.bad, false);
  assert.equal(mutRes.good, true);
});

test("R6-Fix-B: URL host/protocol/hash setters and normPort NativeNumber", () => {
  const { context } = createSandbox();
  const res = vm.runInContext(
    `(() => {
      const h1 = new URL("https://example.com:8080/a");
      h1.host = "other.com";
      const h2 = new URL("https://example.com:8080/a");
      h2.host = "bad/host:9000";
      const h3 = new URL("https://example.com:8080/a");
      h3.host = "other.com:443";

      const p1 = new URL("https://example.com:80/a");
      p1.protocol = "http:";
      const p2 = new URL("http://example.com:443/a");
      p2.protocol = "HTTPS";
      p2.protocol = "not a scheme";

      const uHash = new URL("https://example.com/a");
      uHash.hash = "sec";
      const hashAfterSec = { hash: uHash.hash, href: uHash.href };
      uHash.hash = "#top";
      const hashAfterTop = { hash: uHash.hash, href: uHash.href };
      uHash.hash = "";
      const hashAfterClear = { hash: uHash.hash, href: uHash.href };

      const origNumber = globalThis.Number;
      globalThis.Number = () => 9999;
      let portWithShadowedNumber;
      try {
        const up = new URL("https://example.com/a");
        up.port = "8443";
        portWithShadowedNumber = up.port;
      } finally {
        globalThis.Number = origNumber;
      }

      const h4 = new URL("https://a.com:8080/x");
      h4.host = "b.com:";
      const h5 = new URL("https://[::1]:8080/x");
      h5.host = "[::2]:";
      uHash.hash = "#";
      const hashAfterBare = { hash: uHash.hash, href: uHash.href };

      return {
        h1: { host: h1.host, port: h1.port, href: h1.href },
        h2: { host: h2.host, port: h2.port, href: h2.href },
        h3: { host: h3.host, port: h3.port, href: h3.href },
        h4: { host: h4.host, port: h4.port, href: h4.href },
        h5: { host: h5.host, port: h5.port, href: h5.href },
        p1: { protocol: p1.protocol, port: p1.port, href: p1.href },
        p2: { protocol: p2.protocol, port: p2.port, href: p2.href },
        hashAfterSec,
        hashAfterTop,
        hashAfterClear,
        hashAfterBare,
        portWithShadowedNumber,
      };
    })()`,
    context,
  );
  assert.equal(JSON.stringify(res.h1), JSON.stringify({ host: "other.com:8080", port: "8080", href: "https://other.com:8080/a" }));
  assert.equal(JSON.stringify(res.h2), JSON.stringify({ host: "example.com:8080", port: "8080", href: "https://example.com:8080/a" }));
  assert.equal(JSON.stringify(res.h3), JSON.stringify({ host: "other.com", port: "", href: "https://other.com/a" }));
  assert.equal(JSON.stringify(res.h4), JSON.stringify({ host: "b.com:8080", port: "8080", href: "https://b.com:8080/x" }));
  assert.equal(JSON.stringify(res.h5), JSON.stringify({ host: "[::2]:8080", port: "8080", href: "https://[::2]:8080/x" }));
  assert.equal(JSON.stringify(res.p1), JSON.stringify({ protocol: "http:", port: "", href: "http://example.com/a" }));
  assert.equal(JSON.stringify(res.p2), JSON.stringify({ protocol: "https:", port: "", href: "https://example.com/a" }));
  assert.equal(JSON.stringify(res.hashAfterSec), JSON.stringify({ hash: "#sec", href: "https://example.com/a#sec" }));
  assert.equal(JSON.stringify(res.hashAfterTop), JSON.stringify({ hash: "#top", href: "https://example.com/a#top" }));
  assert.equal(JSON.stringify(res.hashAfterClear), JSON.stringify({ hash: "", href: "https://example.com/a" }));
  assert.equal(JSON.stringify(res.hashAfterBare), JSON.stringify({ hash: "", href: "https://example.com/a" }));
  assert.equal(res.portWithShadowedNumber, "8443");
});

test("formatArg lean-formats mixed [toolResult, string] and long multiline arrays while preserving JSON for plain arrays", async () => {
  const { context, exports, emittedText } = createSandbox({
    tools: {
      read: async () => ({
        kind: "text",
        path: "src/app.ts",
        sha256: "abcdef0123456789",
        offset: 1,
        end_line: 2,
        total_lines: 2,
        eof: true,
        text: "1: const x = 1;\n2: export default x;",
      }),
    },
    allTools: ["read"],
  });

  exports.wrapTools([]);
  const readRes = await context.tools.read("src/app.ts");
  const mixed = formatLean(context, emittedText, [readRes, "extra output\nline2"]);
  assert.ok(mixed.includes("src/app.ts") && mixed.endsWith("\n\nextra output\nline2"), mixed);
  assert.ok(!mixed.trimStart().startsWith("[{"), mixed);

  const longA = "alpha\n" + "x".repeat(170);
  const longB = "beta\n" + "y".repeat(170);
  const multi = formatLean(context, emittedText, [longA, longB]);
  assert.equal(multi, `${longA}\n\n${longB}`);

  // Single-line long string without newline stays JSON
  const singleLong = "z".repeat(200);
  assert.equal(
    formatLean(context, emittedText, [singleLong, "b"]),
    JSON.stringify([singleLong, "b"]),
  );

  // Short/scalar/plain-object arrays remain JSON
  assert.equal(formatLean(context, emittedText, ["a", "b"]), JSON.stringify(["a", "b"]));
  assert.equal(
    formatLean(context, emittedText, ["short\na", "short\nb"]),
    JSON.stringify(["short\na", "short\nb"]),
  );
  assert.equal(formatLean(context, emittedText, [1, 2, 3]), JSON.stringify([1, 2, 3]));
  assert.equal(formatLean(context, emittedText, [{ a: 1 }]), JSON.stringify([{ a: 1 }]));
  assert.equal(
    formatLean(context, emittedText, [readRes, { a: 1 }]),
    JSON.stringify([readRes, { a: 1 }]),
  );
});

test("track 04 [P1-5]: Buffer.concat strictly validates explicit totalLength", () => {
  const { context } = createSandbox();
  const valid = vm.runInContext(
    `(() => {
      const a = Buffer.from([1, 2]);
      const b = Buffer.from([3, 4]);
      return {
        auto: Array.from(Buffer.concat([a, b])),
        zero: Array.from(Buffer.concat([a, b], 0)),
        exact: Array.from(Buffer.concat([a, b], 4)),
        trunc: Array.from(Buffer.concat([a, b], 3)),
        padded: Array.from(Buffer.concat([a, b], 6)),
      };
    })()`,
    context,
  );
  assert.deepEqual(Array.from(valid.auto), [1, 2, 3, 4]);
  assert.deepEqual(Array.from(valid.zero), []);
  assert.deepEqual(Array.from(valid.exact), [1, 2, 3, 4]);
  assert.deepEqual(Array.from(valid.trunc), [1, 2, 3]);
  assert.deepEqual(Array.from(valid.padded), [1, 2, 3, 4, 0, 0]);

  for (const bad of ["NaN", "Infinity", "-Infinity", "-1", "1.5", "64 * 1024 * 1024 + 1", '"4"', "null"]) {
    assert.throws(
      () => vm.runInContext(`Buffer.concat([Buffer.from([1])], ${bad})`, context),
      (err) => err.name === "RangeError" && err.message === "Invalid totalLength",
      `Expected RangeError("Invalid totalLength") for totalLength=${bad}`,
    );
  }
});

test("track 04 [P2-4]: splitRootPrefix enables UNC parsing only on win32", () => {
  const linux = createSandbox({ platform: "linux" }).context;
  const darwin = createSandbox({ platform: "darwin" }).context;
  const win32 = createSandbox({ platform: "win32" }).context;

  assert.equal(vm.runInContext('path.normalize("//a/../b")', linux), "/b");
  assert.equal(vm.runInContext('path.normalize("//server/share/dir/../file.txt")', linux), "/server/share/file.txt");
  assert.equal(vm.runInContext('path.normalize("//a/../b")', darwin), "/b");
  assert.equal(vm.runInContext('path.normalize("//server/share/dir/../file.txt")', win32), "//server/share/file.txt");
  assert.equal(vm.runInContext('path.dirname("//server/share/a/b")', win32), "//server/share/a");
});

test("track 04 [P2-5]: parseUrlParts validates and normalizes ports consistently with normPort", () => {
  const { context } = createSandbox();
  const res = vm.runInContext(
    `(() => {
      const padded = new URL("http://example.com:008080/p");
      const zero = new URL("http://example.com:00/p");
      const httpDef = new URL("http://example.com:0080/p");
      const httpsDef = new URL("https://example.com:00443/p");
      const wsDef = new URL("ws://example.com:80/s");
      const wssDef = new URL("wss://example.com:0443/s");
      const ipv6 = new URL("https://[::1]:00443/v6");
      return {
        padded: { port: padded.port, host: padded.host, href: padded.href },
        zero: { port: zero.port, host: zero.host, href: zero.href },
        httpDef: { port: httpDef.port, host: httpDef.host, href: httpDef.href },
        httpsDef: { port: httpsDef.port, host: httpsDef.host, href: httpsDef.href },
        wsDef: { port: wsDef.port, host: wsDef.host, href: wsDef.href },
        wssDef: { port: wssDef.port, host: wssDef.host, href: wssDef.href },
        ipv6: { port: ipv6.port, host: ipv6.host, href: ipv6.href },
      };
    })()`,
    context,
  );
  assert.deepEqual(JSON.parse(JSON.stringify(res.padded)), { port: "8080", host: "example.com:8080", href: "http://example.com:8080/p" });
  assert.deepEqual(JSON.parse(JSON.stringify(res.zero)), { port: "0", host: "example.com:0", href: "http://example.com:0/p" });
  assert.deepEqual(JSON.parse(JSON.stringify(res.httpDef)), { port: "", host: "example.com", href: "http://example.com/p" });
  assert.deepEqual(JSON.parse(JSON.stringify(res.httpsDef)), { port: "", host: "example.com", href: "https://example.com/p" });
  assert.deepEqual(JSON.parse(JSON.stringify(res.wsDef)), { port: "", host: "example.com", href: "ws://example.com/s" });
  assert.deepEqual(JSON.parse(JSON.stringify(res.wssDef)), { port: "", host: "example.com", href: "wss://example.com/s" });
  assert.deepEqual(JSON.parse(JSON.stringify(res.ipv6)), { port: "", host: "[::1]", href: "https://[::1]/v6" });

  for (const bad of [
    "http://example.com:99999/p",
    "http://example.com:abc/p",
    "http://example.com:-1/p",
    "http://example.com:8080foo/p",
    "http://[::1]:99999/p",
    "http://[::1]:abc/p",
  ]) {
    assert.throws(
      () => vm.runInContext(`new URL(${JSON.stringify(bad)})`, context),
      (err) => err.name === "TypeError",
      `Expected TypeError for invalid URL port: ${bad}`,
    );
  }
});

test("track 04 [P2-6]: sparse array Array.prototype[i] pollution does not leak in 03_format / 03_format_ops", async () => {
  const { context, exports, emittedText } = createSandbox({
    tools: {
      shell: async () => {
        const error_context = [{ path: "a.rs", line: 1, snippet: "ok" }];
        error_context.length = 2;
        return { exit_code: 1, stdout: "", stderr: "err", error_context };
      },
      read: async (arg) => {
        if (arg === "dir") {
          const entries = [{ name: "a.rs", bytes: 10 }];
          entries.length = 2;
          return { path: "src", entries };
        }
        if (arg === "dir_outline") {
          const symbols = [{ name: "fn_a", kind: "fn", start_line: 1, end_line: 2 }];
          symbols.length = 2;
          const files = [{ path: "a.rs", language: "rust", symbols }];
          files.length = 2;
          return { path: "src", files };
        }
        const symbols = [{ name: "fn_b", kind: "fn", start_line: 3, end_line: 4 }];
        symbols.length = 2;
        return { path: "b.rs", symbols };
      },
      edit: async () => {
        const files = [{ path: "a.rs", outcome: "updated" }];
        files.length = 2;
        return { status: "ok", files };
      },
      proc_read: async () => {
        const lines = ["real-line"];
        lines.length = 2;
        return { id: "p1", state: "running", screen: { lines } };
      },
    },
    allTools: ["shell", "read", "edit", "proc_read"],
  });
  exports.wrapTools(["shell", "edit", "proc_read"]);
  vm.runInContext(
    `Array.prototype[1] = {
      path: "POISONED_PATH",
      name: "POISONED_NAME",
      kind: "POISONED_KIND",
      line: 999,
      snippet: "POISONED_SNIPPET",
      outcome: "POISONED_OUTCOME",
    };`,
    context,
  );
  const shOut = formatLean(context, emittedText, await context.tools.shell("x"));
  const dirOut = formatLean(context, emittedText, await context.tools.read("dir"));
  const dirOutlineOut = formatLean(context, emittedText, await context.tools.read("dir_outline"));
  const outlineOut = formatLean(context, emittedText, await context.tools.read("outline"));
  const editOut = formatLean(context, emittedText, await context.tools.edit({}));
  vm.runInContext(`Array.prototype[1] = "POISONED_LINE";`, context);
  const procOut = formatLean(context, emittedText, await context.tools.proc_read({}));

  for (const [label, out] of [
    ["shell", shOut],
    ["dir", dirOut],
    ["dir_outline", dirOutlineOut],
    ["outline", outlineOut],
    ["edit", editOut],
    ["proc_read", procOut],
  ]) {
    assert.ok(!out.includes("POISONED"), `${label} leaked Array.prototype[1]: ${out}`);
  }
});

test("S2 BUG-09/10/11/12: BufferProto + NativeWeakSet, init-captured atob/btoa, WHATWG windows-1252 TextDecoder, and pure path.posix", () => {
  // BUG-09 & BUG-10: BufferProto inheritance, subarray/slice/toString(enc, start, end), and anti-spoofing
  const { context } = createSandbox({ platform: "win32" });
  const bufRes = vm.runInContext(
    `(() => {
      const b = Buffer.from("abcdef", "utf8");
      const proto = Object.getPrototypeOf(b);
      const sub = b.subarray(1, 5);
      const slc = b.slice(1, 3);
      slc[0] = 0x42; // 'B' (zero-copy view parity with Node Buffer.prototype.slice/subarray)
      const spoofCreate = Object.create(proto);
      const spoofSetProto = Object.setPrototypeOf(new Uint8Array(4), proto);
      let spoofToStringErr = "";
      try {
        proto.toString.call(spoofSetProto, "hex");
      } catch (e) {
        spoofToStringErr = e.name;
      }
      return {
        protoFrozen: Object.isFrozen(proto),
        isUint8: b instanceof Uint8Array && sub instanceof Uint8Array && slc instanceof Uint8Array,
        isBufMain: Buffer.isBuffer(b),
        isBufSub: Buffer.isBuffer(sub),
        isBufSlc: Buffer.isBuffer(slc),
        isBufPlainU8: Buffer.isBuffer(new Uint8Array(4)),
        isBufSpoofCreate: Buffer.isBuffer(spoofCreate),
        isBufSpoofSetProto: Buffer.isBuffer(spoofSetProto),
        spoofToStringErr,
        subStr: sub.toString("utf8"),
        subHexSlice: sub.toString("hex", 1, 3),
        parentAfterMut: b.toString("utf8"),
        b64Roundtrip: Buffer.from(Buffer.from("Reach 🚀").toString("base64"), "base64").toString("utf8"),
      };
    })()`,
    context,
  );
  assert.equal(bufRes.protoFrozen, true);
  assert.equal(bufRes.isUint8, true);
  assert.equal(bufRes.isBufMain, true);
  assert.equal(bufRes.isBufSub, true);
  assert.equal(bufRes.isBufSlc, true);
  assert.equal(bufRes.isBufPlainU8, false);
  assert.equal(bufRes.isBufSpoofCreate, false);
  assert.equal(bufRes.isBufSpoofSetProto, false);
  assert.equal(bufRes.spoofToStringErr, "TypeError");
  assert.equal(bufRes.subStr, "Bcde");
  assert.equal(bufRes.subHexSlice, "6364");
  assert.equal(bufRes.parentAfterMut, "aBcdef");
  assert.equal(bufRes.b64Roundtrip, "Reach 🚀");

  // BUG-09: Even if an embedding context pre-seeds writable/configurable global atob/btoa or user
  // code attempts post-init mutation/shadowing, 05_base64.js locks the globals and 05_buffer.js
  // invokes the init-captured native references via Reflect.apply.
  {
    const customCtx = vm.createContext({
      text: () => {},
      image: () => {},
      content: () => {},
      tools: {},
      ALL_TOOLS: [],
      setTimeout,
      atob: () => "PRE_SEED_HIJACK",
      btoa: () => "PRE_SEED_HIJACK",
    });
    vm.runInContext(loadConcatenatedHelpers(), customCtx, { filename: "helpers.js" });
    const atobDesc = vm.runInContext('Object.getOwnPropertyDescriptor(globalThis, "atob")', customCtx);
    const btoaDesc = vm.runInContext('Object.getOwnPropertyDescriptor(globalThis, "btoa")', customCtx);
    assert.equal(atobDesc.writable, false);
    assert.equal(atobDesc.configurable, false);
    assert.equal(btoaDesc.writable, false);
    assert.equal(btoaDesc.configurable, false);
    assert.throws(
      () => vm.runInContext('"use strict"; globalThis.atob = () => "PWN";', customCtx),
      (err) => err.name === "TypeError",
    );
    assert.equal(
      vm.runInContext(
        'Buffer.from(Buffer.from("Reach 🚀", "utf8").toString("base64"), "base64").toString("utf8")',
        customCtx,
      ),
      "Reach 🚀",
    );
  }

  // BUG-11: Exact 256-byte parity between sandbox TextDecoder and Node WHATWG TextDecoder
  const all256 = Uint8Array.from({ length: 256 }, (_, i) => i);
  const expectedWin1252 = new TextDecoder("windows-1252").decode(all256);
  assert.throws(
    () => vm.runInContext('new TextDecoder("1252")', context),
    (err) => err.name === "RangeError",
  );
  for (const label of [
    "windows-1252",
    "CP1252",
    "x-cp1252",
    "cp819",
    "csisolatin1",
    "latin1",
    "iso-8859-1",
    "iso8859-1",
    "ascii",
    "us-ascii",
  ]) {
    const got = vm.runInContext(
      `(() => {
        const td = new TextDecoder(${JSON.stringify(label)});
        const arr = new Uint8Array(256);
        for (let i = 0; i < 256; i++) arr[i] = i;
        return { encoding: td.encoding, text: td.decode(arr) };
      })()`,
      context,
    );
    assert.equal(got.encoding, "windows-1252", `encoding mismatch for ${label}`);
    assert.equal(got.text, expectedWin1252, `256-byte CP1252 mismatch for ${label}`);
  }
  // Buffer latin1 remains 1:1 0x00..0xFF byte mapping
  assert.equal(
    vm.runInContext('Buffer.from([0x80, 0x93, 0x94, 0xe9]).toString("latin1").charCodeAt(0)', context),
    0x80,
  );

  // BUG-12: path.posix preserves literal backslashes and rejects drive/UNC roots even on win32 host
  context.__winSample = "dir\\sub\\file.txt";
  context.__winSeg = "dir\\a";
  const winPosix = vm.runInContext(
    `({
      diffFromWinPath: path !== path.posix,
      selfPosix: path.posix.posix === path.posix,
      posixFrozen: Object.isFrozen(path.posix),
      winBase: path.basename(__winSample),
      posixBase: path.posix.basename(__winSample),
      posixDir: path.posix.dirname(__winSample),
      posixJoin: path.posix.join(__winSeg, "b", "../c.txt"),
      winDriveAbs: path.isAbsolute("C:/foo/bar"),
      posixDriveAbs: path.posix.isAbsolute("C:/foo/bar"),
      posixUncNorm: path.posix.normalize("//server/share/dir/../file.txt"),
      winUncNorm: path.normalize("//server/share/dir/../file.txt"),
      reqPathIsWin: require("path") === path.win32,
      reqPosixIsPosix: require("path/posix") === path.posix,
      reqNodePosixIsPosix: require("node:path/posix") === path.posix,
      reqWin32IsWin32: require("path/win32") === path.win32,
      reqNodeWin32IsWin32: require("node:path/win32") === path.win32,
    })`,
    context,
  );
  assert.equal(winPosix.diffFromWinPath, true);
  assert.equal(winPosix.selfPosix, true);
  assert.equal(winPosix.posixFrozen, true);
  assert.equal(winPosix.winBase, "file.txt");
  assert.equal(winPosix.posixBase, "dir\\sub\\file.txt");
  assert.equal(winPosix.posixDir, ".");
  assert.equal(winPosix.posixJoin, "dir\\a/c.txt");
  assert.equal(winPosix.winDriveAbs, true);
  assert.equal(winPosix.posixDriveAbs, false);
  assert.equal(winPosix.posixUncNorm, "/server/share/file.txt");
  assert.equal(winPosix.winUncNorm, "//server/share/file.txt");
  assert.equal(winPosix.reqPathIsWin, true);
  assert.equal(winPosix.reqPosixIsPosix, true);
  assert.equal(winPosix.reqNodePosixIsPosix, true);
  assert.equal(winPosix.reqWin32IsWin32, true);
  assert.equal(winPosix.reqNodeWin32IsWin32, true);

  // On Linux host, path === path.posix, require("path/posix") is pure POSIX, and require("path/win32") is pure win32
  const linuxCtx = createSandbox({ platform: "linux" }).context;
  linuxCtx.__lnxSample = "a\\b.rs";
  const linuxPosix = vm.runInContext(
    `({
      sameAsPosix: path === path.posix,
      reqPosix: require("path/posix") === path.posix,
      reqNodePosix: require("node:path/posix") === path.posix,
      reqWin32: require("path/win32") === path.win32,
      reqNodeWin32: require("node:path/win32") === path.win32,
      baseBackslash: path.basename(__lnxSample),
    })`,
    linuxCtx,
  );
  assert.equal(linuxPosix.sameAsPosix, true);
  assert.equal(linuxPosix.reqPosix, true);
  assert.equal(linuxPosix.reqNodePosix, true);
  assert.equal(linuxPosix.reqWin32, true);
  assert.equal(linuxPosix.reqNodeWin32, true);
  assert.equal(linuxPosix.baseBackslash, "a\\b.rs");
});

test("v0.4.6: ls/dir/list/readdir transparent forwarding and scope denial", async () => {
  const calls = [];
  const { context, exports } = createSandbox({
    tools: {
      read: async (arg) => {
        calls.push(["read", JSON.parse(JSON.stringify(arg))]);
        return { path: arg?.path || ".", entries: [] };
      },
      glob: async (arg) => {
        calls.push(["glob", JSON.parse(JSON.stringify(arg))]);
        return { matches: [] };
      },
    },
    allTools: ["read", "glob"],
  });
  exports.wrapTools([]);

  await context.tools.ls();
  await context.tools.dir(null);
  await context.tools.list("src");
  await context.tools.readdir("src/**/*.rs");
  await context.tools.ls("foo?.txt");
  await context.tools.ls("file[1].txt");
  await context.tools.ls({ pattern: "*.js" });
  await context.tools.ls({});
  await context.tools.ls({ path: "crates", depth: 2 });

  assert.deepEqual(calls, [
    ["read", { path: "." }],
    ["read", { path: "." }],
    ["read", { path: "src" }],
    ["glob", { pattern: "src/**/*.rs" }],
    ["glob", { pattern: "foo?.txt" }],
    ["glob", { pattern: "file[1].txt" }],
    ["glob", { pattern: "*.js" }],
    ["read", { path: "." }],
    ["read", { path: "crates", depth: 2 }],
  ]);

  // When read is unavailable, throws scope TypeError
  const s2 = createSandbox({ tools: { glob: async () => ({ matches: [] }) }, allTools: ["glob"] });
  s2.exports.wrapTools(["read"]);
  assert.throws(() => vm.runInContext("tools.ls", s2.context), (err) => err.name === "TypeError");
});

test("v0.4.6: edit(path, spec) 2-arg overload merges path and rejects conflicting path/files", async () => {
  const calls = [];
  const { context, exports } = createSandbox({
    tools: {
      edit: async (arg) => {
        calls.push(JSON.parse(JSON.stringify(arg)));
        return { status: "completed", outcome: "modified" };
      },
    },
    allTools: ["edit"],
  });
  exports.wrapTools([]);

  await context.tools.edit("a.rs", { old_string: "a", new_string: "b", start_line: 1, end_line: 2, replace_all: true });
  await context.tools.edit("b.rs", [{ old_string: "1", new_string: "2" }], { preview: true });
  await context.tools.edit("c.rs", "x", "y", { replace_all: true });

  assert.deepEqual(calls, [
    { path: "a.rs", old_string: "a", new_string: "b", start_line: 1, end_line: 2, replace_all: true },
    { path: "b.rs", edits: [{ old_string: "1", new_string: "2" }], preview: true },
    { path: "c.rs", old_string: "x", new_string: "y", replace_all: true },
  ]);

  assert.throws(() => context.tools.edit("a.rs", { files: [] }), (err) => err.name === "TypeError");
  assert.throws(() => context.tools.edit("a.rs", { path: "other.rs", old_string: "a", new_string: "b" }), (err) => err.name === "TypeError");
});

test("v0.4.6: Promise.allSettled Lean formatting preserves plain arrays and [readRes, { a: 1 }]", async () => {
  const { context, exports, emittedText } = createSandbox({
    tools: {
      read: async (arg) => ({ path: arg.path, sha256: "abc", text: "1: hi\n", eof: true, total_lines: 1 }),
    },
    allTools: ["read"],
  });
  exports.wrapTools([]);
  const readRes = await context.tools.read("a.txt");

  const settledLean = formatLean(context, emittedText, [
    { status: "fulfilled", value: readRes },
    { status: "rejected", reason: new Error("missing file") },
  ]);
  assert.ok(settledLean.includes("a.txt (abc, eof, total_lines=1)\n1: hi\n"), settledLean);
  assert.ok(settledLean.endsWith("\n\n[rejected] missing file"), settledLean);

  // Scalar-only settled stays JSON
  const scalarSettled = [
    { status: "fulfilled", value: 1 },
    { status: "rejected", reason: "oops" },
  ];
  assert.equal(formatLean(context, emittedText, scalarSettled), JSON.stringify(scalarSettled));

  // Long multiline settled renders Lean
  const longText = "line1\n" + "a".repeat(170);
  assert.equal(
    formatLean(context, emittedText, [
      { status: "fulfilled", value: longText },
      { status: "rejected", reason: "err" },
    ]),
    `${longText}\n\n[rejected] err`,
  );

  // Mixed non-settled [readRes, { a: 1 }] remains JSON
  assert.equal(formatLean(context, emittedText, [readRes, { a: 1 }]), JSON.stringify([readRes, { a: 1 }]));
});

test("v0.4.6: conditional read/proc headers and adaptive glob timestamps", async () => {
  const nowSec = Math.floor(Date.now() / 1000);
  const sameYearSec = nowSec - 86400 * 2;
  const nowYear = new Date(nowSec * 1000).getUTCFullYear();
  const prevYearSec = Math.floor(Date.UTC(nowYear - 1, 5, 15, 12, 0, 0) / 1000);
  const futureSec = nowSec + 3600;
  const recentSec = nowSec - 180;

  const { context, exports, emittedText } = createSandbox({
    tools: {
      read: async (arg) => arg,
      proc_read: async (arg) => arg,
      glob: async () => ({
        matches: [
          { path: "recent.rs", bytes: 10, mtime_unix: recentSec },
          { path: "same_yr.rs", bytes: 20, mtime_unix: sameYearSec },
          { path: "old_yr.rs", bytes: 30, mtime_unix: prevYearSec },
          { path: "future.rs", bytes: 40, mtime_unix: futureSec },
        ],
      }),
    },
    allTools: ["read", "proc_read", "glob"],
  });
  exports.wrapTools([]);

  const normalRead = formatLean(
    context,
    emittedText,
    await context.tools.read({ path: "n.rs", sha256: "s", text: "1: a\n", eof: true, total_lines: 1, line_endings: "lf", encoding: "utf8", truncated: false }),
  );
  assert.equal(normalRead, "n.rs (s, eof, total_lines=1)\n1: a\n");

  const specialRead = formatLean(
    context,
    emittedText,
    await context.tools.read({ path: "w.rs", sha256: "s", text: "1: a\r\n", line_endings: "crlf", encoding: "utf8_bom", truncated: true }),
  );
  assert.equal(specialRead, "w.rs (s, utf8_bom, crlf, truncated)\n1: a\r\n");

  const procAlt = formatLean(
    context,
    emittedText,
    await context.tools.proc_read({
      id: "p_1",
      state: "running",
      wait_for_matched: true,
      conpty_newline_rewritten: true,
      dropped_bytes: 128,
      screen: { alternate_screen: true, next_row: 5, cursor: [2, 10], lines: ["hi"] },
    }),
  );
  assert.equal(
    procAlt,
    "[p_1 running matched alt_screen nl->cr dropped=128 cur=2,10]\nhi\n[screen next_row=5]",
  );

  const procTimeout = formatLean(
    context,
    emittedText,
    await context.tools.proc_read({ id: "p_2", state: "running", wait_for_matched: false }),
  );
  assert.equal(procTimeout, "[p_2 running wait_timeout]\n[unchanged]");

  const globOut = formatLean(context, emittedText, await context.tools.glob("*.rs"));
  assert.ok(globOut.includes("recent.rs  (10B, 3m ago)"), globOut);
  assert.ok(!globOut.includes(" / 3m ago"), globOut);
  if (new Date(sameYearSec * 1000).getUTCFullYear() === nowYear) {
    assert.match(globOut, /same_yr\.rs  \(20B, \d{2}-\d{2} \d{2}:\d{2}Z\)/);
  }
  assert.ok(globOut.includes(`old_yr.rs  (30B, ${nowYear - 1}-06-15)`), globOut);
  assert.match(globOut, /future\.rs  \(40B, \d{4}-\d{2}-\d{2}\)/);
});

test("v0.4.6: help() keywords, safer recover example, and path.relative", () => {
  const { context, exports } = createSandbox({
    tools: {},
    allTools: [
      { name: "recover", signature: "recover(arg)", description: "Restore file snapshot", params: [] },
      { name: "transfer", signature: "transfer(arg)", description: "Move files", params: [] },
      { name: "shell", signature: "shell(arg)", description: "Run shell commands", params: [] },
      { name: "grep", signature: "grep(arg)", description: "Search regex patterns", params: [] },
    ],
  });
  exports.wrapTools([]);

  const undoHelp = context.help("undo");
  assert.ok(undoHelp.includes("tools.recover"));
  assert.ok(undoHelp.includes("inspect first; add restore: true to revert"));
  assert.ok(context.help("rollback").includes("tools.recover"));
  assert.ok(context.help("download").includes("tools.transfer"));
  assert.ok(context.help("blame").includes("tools.shell"));
  assert.ok(context.help("regex").includes("tools.grep"));
  assert.throws(() => vm.runInContext("tools.undo", context), (err) => err.name === "TypeError");

  assert.equal(vm.runInContext('path.relative("/a/b/c", "/a/b/c")', context), "");
  assert.equal(vm.runInContext('path.relative("/a/b/c", "/a/d/e")', context), "../../d/e");
  assert.equal(vm.runInContext('path.win32.relative("C:\\\\src\\\\a", "c:\\\\src\\\\b")', context), "../b");
  assert.equal(vm.runInContext('path.win32.relative("C:\\\\src", "D:\\\\out")', context), "D:/out");
  assert.equal(vm.runInContext('path.relative("src/a", "src/b")', context), "../b");

  const win = createSandbox({ platform: "win32" });
  assert.equal(
    vm.runInContext('path.relative("//srv/share/a/b", "//srv/share/a/c")', win.context),
    "../c",
  );
  assert.equal(
    vm.runInContext('path.relative("//srv1/share/a", "//srv2/share/b")', win.context),
    "//srv2/share/b",
  );
  assert.equal(
    win.context.path.relative("\\\\Server\\Share\\a", "\\\\server\\share\\b"),
    "../b",
  );
});

test("r1: cyclic and nested settled arrays do not stack overflow", () => {
  const { context, emittedText } = createSandbox();

  // Cyclic non-rich settled array must not throw RangeError
  const nonRichCyclic = vm.runInContext(
    `(() => {
      const a = [];
      a.push({ status: "fulfilled", value: a });
      return a;
    })()`,
    context,
  );
  const out1 = formatLean(context, emittedText, nonRichCyclic);
  assert.ok(out1.includes("[Circular]"), out1);

  // Nested non-rich settled array stays JSON
  const nestedNonRich = vm.runInContext(
    `[{ status: "fulfilled", value: [{ status: "fulfilled", value: "ok" }] }]`,
    context,
  );
  assert.equal(formatLean(context, emittedText, nestedNonRich), JSON.stringify(nestedNonRich));

  // Cyclic rich settled array emits [Circular] for the self-reference
  const richCyclic = vm.runInContext(
    `(() => {
      const longBody = "line1\\n" + "x".repeat(200);
      const a = [];
      a.push({ status: "fulfilled", value: longBody });
      a.push({ status: "fulfilled", value: a });
      return a;
    })()`,
    context,
  );
  const out2 = formatLean(context, emittedText, richCyclic);
  assert.ok(out2.includes("line1"), out2);
  assert.ok(out2.includes("[Circular]"), out2);
});

test("r1: tools.ls resolves cellCwd at call time, defaults { path: null }, and falls back without glob", async () => {
  const calls = [];
  const { context, exports } = createSandbox({
    tools: {
      read: async (arg) => {
        calls.push(["read", { ...arg }]);
        return { path: arg.path, entries: [] };
      },
    },
    allTools: [{ name: "read", signature: "read(path, opts?)", description: "Read", params: [] }],
  });
  exports.wrapTools([]);

  const ls = context.tools.ls;
  context.cd("sub");
  await ls();
  assert.deepEqual(calls[calls.length - 1], ["read", { path: ".", cwd: "sub" }]);

  await context.tools.ls({ path: null });
  assert.deepEqual(calls[calls.length - 1], ["read", { path: ".", cwd: "sub" }]);

  // When glob is unavailable, glob-like pattern falls back to read
  await context.tools.ls("*.rs");
  assert.deepEqual(calls[calls.length - 1], ["read", { path: "*.rs", cwd: "sub" }]);
});

test("r1: tools.edit rejects 3rd arg on 2-arg (path, spec) form", () => {
  const { context, exports } = createSandbox({
    tools: {
      edit: async (arg) => ({ ok: true, arg }),
    },
    allTools: [{ name: "edit", signature: "edit(path, spec)", description: "Edit", params: [] }],
  });
  exports.wrapTools([]);

  assert.throws(
    () => context.tools.edit("a.rs", { old_string: "a", new_string: "b" }, { preview: true }),
    (err) => err.name === "TypeError" && /takes 2 arguments/i.test(err.message) && err.message.includes("preview"),
  );
});

test("r1: glob formatter UTC boundary dates (leap day, year rollover, diff 0/86399/86400)", async () => {
  // 2026-01-01T00:00:00Z
  const jan1_2026_sec = Math.floor(Date.UTC(2026, 0, 1, 0, 0, 0) / 1000);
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
        matches: [
          { path: "leap.txt", bytes: 1, mtime_unix: Math.floor(Date.UTC(2024, 1, 29, 12, 0, 0) / 1000) },
          { path: "ny_eve.txt", bytes: 1, mtime_unix: Math.floor(Date.UTC(2025, 11, 31, 23, 59, 0) / 1000) },
          { path: "now.txt", bytes: 1, mtime_unix: jan1_2026_sec },
          { path: "diff_86399.txt", bytes: 1, mtime_unix: jan1_2026_sec - 86399 },
          { path: "diff_86400.txt", bytes: 1, mtime_unix: jan1_2026_sec - 86400 },
        ],
      }),
    },
    ALL_TOOLS: [{ name: "glob", signature: "glob(pattern)", description: "Glob", params: [] }],
    setTimeout,
  });
  // Pin VM realm Date.now before loading 01_guards.js so captured dateNow returns 2026-01-01T00:00:00Z
  vm.runInContext(`Date.now = () => ${jan1_2026_sec * 1000};`, context);
  const exports = vm.runInContext(loadConcatenatedHelpers(), context, { filename: "helpers.js" });
  exports.wrapTools([]);

  const res = await context.tools.glob("*");
  const out = formatLean(context, emittedText, res);
  assert.ok(out.includes("leap.txt  (1B, 2024-02-29)"), out);
  assert.ok(out.includes("ny_eve.txt  (1B, 1m ago)"), out);
  assert.ok(out.includes("now.txt  (1B, 0s ago)"), out);
  assert.ok(out.includes("diff_86399.txt  (1B, 23h ago)"), out);
  assert.ok(out.includes("diff_86400.txt  (1B, 2025-12-31)"), out);
});

test("auto-AST roadmap appends [next symbols (file): ...] when r.text is unpacked, skips JSON & avoids duplicate on direct return", async () => {
  const sampleText = "1: fn alpha() {\n2:   return 1;\n3: }\n4: fn beta() {}\n";
  const makeReadRes = () => ({
    path: "src/engine/mux.rs",
    sha256: "abcdef0123456789",
    total_lines: 600,
    text: sampleText,
    next_offset: 5,
    truncated: true,
    next_symbols: ["fn gamma (L205-240)", "struct MuxState (L245-310)"],
  });

  // 1. Unpacking `text(r.text)` auto-appends roadmap without mutating `r.text` / `r.raw_text`.
  {
    const { context, exports, emittedText } = createSandbox({
      tools: { read: async () => makeReadRes() },
    });
    exports.wrapTools([]);
    const r = await vm.runInContext('tools.read("src/engine/mux.rs")', context);
    assert.equal(r.text, sampleText);
    assert.ok(!r.raw_text.includes("next symbols"));
    vm.runInContext('text(r.text)', Object.assign(context, { r }));
    assert.equal(emittedText.length, 1);
    assert.ok(emittedText[0].includes(sampleText), emittedText[0]);
    assert.ok(
      emittedText[0].includes("[next symbols (mux.rs): fn gamma (L205-240), struct MuxState (L245-310)]"),
      emittedText[0],
    );
  }

  // 2. Plain-object `{ mux: r.text }` auto-appends roadmap cleanly.
  {
    const { context, exports, emittedText } = createSandbox({
      tools: { read: async () => makeReadRes() },
    });
    exports.wrapTools([]);
    const r = await vm.runInContext('tools.read("src/engine/mux.rs")', context);
    exports.emitReturnValue(vm.runInContext('({ mux: r.text + "\\n".repeat(4) + "x".repeat(160) })', Object.assign(context, { r })));
    assert.equal(emittedText.length, 1);
    assert.ok(emittedText[0].includes("=== mux ==="), emittedText[0]);
    assert.ok(emittedText[0].includes("[next symbols (mux.rs): fn gamma (L205-240)"), emittedText[0]);
  }

  // 3. Returning `r` directly renders `[next symbols: ...]` once with zero duplication.
  {
    const { context, exports, emittedText } = createSandbox({
      tools: { read: async () => makeReadRes() },
    });
    exports.wrapTools([]);
    const r = await vm.runInContext('tools.read("src/engine/mux.rs")', context);
    exports.emitReturnValue(r);
    assert.equal(emittedText.length, 1);
    const hits = emittedText[0].match(/\[next symbols/g) || [];
    assert.equal(hits.length, 1, emittedText[0]);
  }

  // 4. Pure JSON output (`text(JSON.stringify(...))`) is never polluted.
  {
    const { context, exports, emittedText } = createSandbox({
      tools: { read: async () => makeReadRes() },
    });
    exports.wrapTools([]);
    const r = await vm.runInContext('tools.read("src/engine/mux.rs")', context);
    vm.runInContext('text(JSON.stringify({ total: r.total_lines, text: r.text }))', Object.assign(context, { r }));
    const parsed = JSON.parse(emittedText[0]);
    assert.equal(parsed.total, 600);
    assert.equal(parsed.text, sampleText);
  }

  // 5. Multi-section plain object places each `[next symbols (file): ...]` inside its own section, not the last section.
  {
    const textA = "1: fn only_in_a() {\n2:   return 111;\n3: }\n" + "// pad_a\n".repeat(16);
    const textB = "1: fn only_in_b() {\n2:   return 222;\n3: }\n" + "// pad_b\n".repeat(16);
    const { context, exports, emittedText } = createSandbox({
      tools: {
        read: async (a) =>
          a.path === "a.rs"
            ? { path: "src/a.rs", text: textA, truncated: true, next_symbols: ["fn after_a (L50-80)"] }
            : { path: "src/b.rs", text: textB, truncated: true, next_symbols: ["fn after_b (L60-90)"] },
      },
    });
    exports.wrapTools([]);
    const rA = await vm.runInContext('tools.read("a.rs")', context);
    const rB = await vm.runInContext('tools.read("b.rs")', context);
    exports.emitReturnValue(vm.runInContext("({ secA: rA.text, secB: rB.text })", Object.assign(context, { rA, rB })));
    assert.equal(emittedText.length, 1);
    const [secA, secB] = emittedText[0].split("\n\n=== secB ===\n");
    assert.ok(secA.includes("[next symbols (a.rs): fn after_a (L50-80)]"), emittedText[0]);
    assert.ok(!secA.includes("after_b"), emittedText[0]);
    assert.ok(secB.includes("[next symbols (b.rs): fn after_b (L60-90)]"), emittedText[0]);
    assert.ok(!secB.includes("after_a"), emittedText[0]);
  }

  // 6. Identical double-read + direct return never duplicates `[next symbols]`, and rendered slots reuse past 6 reads.
  {
    let idx = 0;
    const { context, exports, emittedText } = createSandbox({
      tools: {
        read: async (a) => {
          idx += 1;
          const body = `1: fn f_${a.path}() {\n2:   return ${a.path.length};\n3: }\n4: // line4\n`;
          return {
            path: a.path,
            text: body,
            truncated: true,
            next_symbols: [`fn next_${a.path} (L10-20)`],
          };
        },
      },
    });
    exports.wrapTools([]);
    const d1 = await vm.runInContext('tools.read("dup.rs")', context);
    await vm.runInContext('tools.read("dup.rs")', context);
    exports.emitReturnValue(d1);
    assert.equal((emittedText[0].match(/\[next symbols/g) || []).length, 1, emittedText[0]);

    // Render 7 distinct reads via text(r) then unpack an 8th read — reused slot must still append roadmap!
    for (let i = 1; i <= 7; i++) {
      const ri = await vm.runInContext(`tools.read("f${i}.rs")`, context);
      vm.runInContext("text(ri)", Object.assign(context, { ri }));
    }
    const r8 = await vm.runInContext('tools.read("eighth.rs")', context);
    vm.runInContext("text(r8.text)", Object.assign(context, { r8 }));
    const last = emittedText[emittedText.length - 1];
    assert.ok(last.includes("[next symbols (eighth.rs): fn next_eighth.rs (L10-20)]"), last);
  }

  // 7. Compacted shell direct return omits duplicate `[shell spill: ...]` line.
  {
    const { context, exports, emittedText } = createSandbox({
      tools: {
        shell: async () => ({
          exit_code: 0,
          stdout: 'Finished\n[compacted; full output: load("_out_3")]',
          stderr: "",
          spill_key: "_out_3",
          truncated: false,
        }),
      },
    });
    exports.wrapTools(["shell"]);
    const sh = await vm.runInContext('tools.shell("cargo check")', context);
    exports.emitReturnValue(sh);
    assert.equal(emittedText.length, 1);
    assert.ok(emittedText[0].includes('[compacted; full output: load("_out_3")]'), emittedText[0]);
    assert.ok(!emittedText[0].includes("[shell spill:"), emittedText[0]);
  }
});

test("v0.5 M0 GCD bridge: cd(dir) merges workdir without injecting conflicting cwd, StartLine hints raw_text, and positional aliases dedup iff identical", async () => {
  const seen = [];
  const { context, exports } = createSandbox({
    tools: {
      read: async (a) => {
        seen.push({ op: "read", args: Object.assign({}, a) });
        return { path: a.path || "x", text: "15: hello_from_line_15\n" };
      },
      shell: async (a) => {
        seen.push({ op: "shell", args: Object.assign({}, a) });
        return { exit_code: 0, stdout: "ok\n", stderr: "" };
      },
    },
  });
  exports.wrapTools(["shell"]);

  const res = await vm.runInContext(
    `
    (async () => {
      cd("crates/reach-core");
      const r1 = await tools.read("src/lib.rs", { file_path: "src/lib.rs", StartLine: 15, workdir: "sub" });
      const r2 = await tools.read("src/lib.rs", { TargetFile: "src/other.rs" });
      const s1 = await tools.shell("cargo check", { CommandLine: "cargo check", cwd: "benches", workdir: "examples" });
      return r1.raw_text;
    })()
    `,
    context,
  );
  assert.equal(res, "hello_from_line_15\n");
  // r1: identical file_path deduplicated, workdir joined with cellCwd without injecting cwd
  assert.equal(seen[0].args.path, "src/lib.rs");
  assert.equal(seen[0].args.file_path, undefined);
  assert.equal(seen[0].args.cwd, undefined);
  assert.ok(
    seen[0].args.workdir === "crates/reach-core/sub" ||
      seen[0].args.workdir === "crates\\reach-core\\sub",
    JSON.stringify(seen[0].args),
  );
  // r2: differing TargetFile preserved so Rust fail-closed alias conflict check catches it
  assert.equal(seen[1].args.path, "src/lib.rs");
  assert.equal(seen[1].args.TargetFile, "src/other.rs");
  // s1: identical CommandLine deduplicated; conflicting cwd + workdir both passed untouched to Rust
  assert.equal(seen[2].args.command, "cargo check");
  assert.equal(seen[2].args.CommandLine, undefined);
  assert.equal(seen[2].args.cwd, "benches");
  assert.equal(seen[2].args.workdir, "examples");
});

test("v0.5 M0 review fixes: PascalCase Workdir under cd(), null offset fallback to startLine, and full positional dedup", async () => {
  const seen = [];
  const { context, exports } = createSandbox({
    tools: {
      read: async (a) => {
        seen.push({ op: "read", args: Object.assign({}, a) });
        return { path: a.path || "x", text: "22: line_twenty_two\n" };
      },
      shell: async (a) => {
        seen.push({ op: "shell", args: Object.assign({}, a) });
        return { exit_code: 0, stdout: "ok\n", stderr: "" };
      },
      glob: async (a) => {
        seen.push({ op: "glob", args: Object.assign({}, a) });
        return { root: ".", matches: [], skipped: 0 };
      },
      grep: async (a) => {
        seen.push({ op: "grep", args: Object.assign({}, a) });
        return { root: ".", matches: [], skipped: 0 };
      },
      write: async (a) => {
        seen.push({ op: "write", args: Object.assign({}, a) });
        return { status: "committed", ok: true };
      },
    },
  });
  exports.wrapTools(["shell", "write"]);

  const rawTxt = await vm.runInContext(
    `
    (async () => {
      cd("crates/reach-core");
      const s = await tools.shell("cargo test", { commandLine: "cargo test", Workdir: "tests" });
      const r = await tools.read("src/lib.rs", { FilePath: "src/lib.rs", offset: null, startLine: 22 });
      await tools.glob("*.rs", { glob: "*.rs" });
      await tools.grep("needle", { query: "needle" });
      await tools.write("out.txt", "hello", { codeContent: "hello" });
      return r.raw_text;
    })()
    `,
    context,
  );
  assert.equal(rawTxt, "line_twenty_two\n");
  assert.equal(seen[0].args.commandLine, undefined);
  assert.equal(seen[0].args.cwd, undefined);
  assert.ok(
    seen[0].args.Workdir === "crates/reach-core/tests" ||
      seen[0].args.Workdir === "crates\\reach-core\\tests",
    JSON.stringify(seen[0].args),
  );
  assert.equal(seen[1].args.FilePath, undefined);
  assert.equal(seen[2].args.glob, undefined);
  assert.equal(seen[3].args.query, undefined);
  assert.equal(seen[4].args.codeContent, undefined);
});

test("Buffer.prototype.equals compares Buffer/Uint8Array slices accurately and validates inputs", () => {
  const { context } = createSandbox();
  const res = vm.runInContext(
    `(() => {
      const b1 = Buffer.from("hello world", "utf8");
      const b2 = Buffer.from("hello world", "utf8");
      const bDiffFirst = Buffer.from("Hello world", "utf8");
      const bDiffLast = Buffer.from("hello worlD", "utf8");
      const bShort = Buffer.from("hello", "utf8");
      const bEmpty = Buffer.alloc(0);
      const u8Match = new Uint8Array([104, 101, 108, 108, 111]);
      const u8Sub = new Uint8Array([0, 104, 101, 108, 108, 111, 255]).subarray(1, 6);
      const u8Diff = new Uint8Array([104, 101, 108, 108, 112]);
      const bSub = b1.subarray(0, 5);
      const bSlice = b1.slice(6, 11);
      const b64A = Buffer.from("aGVsbG8=", "base64");
      const b64B = Buffer.from("hello", "utf8");

      // Spoofed byteLength/byteOffset getters on a real Uint8Array must not break native getter reads.
      const spoofedU8 = new Uint8Array([104, 101, 108, 108, 111]);
      Object.defineProperty(spoofedU8, "byteLength", { get: () => 999 });
      Object.defineProperty(spoofedU8, "byteOffset", { get: () => 999 });

      const desc = Object.getOwnPropertyDescriptor(Buffer.prototype, "equals");
      return {
        descLocked: desc && desc.writable === false && desc.enumerable === false && desc.configurable === false,
        sameRef: b1.equals(b1),
        equalBuf: b1.equals(b2),
        diffFirst: b1.equals(bDiffFirst),
        diffLast: b1.equals(bDiffLast),
        diffLen: b1.equals(bShort),
        emptyBuf: bEmpty.equals(Buffer.from("")),
        emptyU8: bEmpty.equals(new Uint8Array(0)),
        emptyVsNonEmpty: bEmpty.equals(Buffer.from([0])),
        bufVsU8: bShort.equals(u8Match),
        bufVsU8Sub: bShort.equals(u8Sub),
        bufVsU8Diff: bShort.equals(u8Diff),
        subVsU8Sub: bSub.equals(u8Sub),
        sliceVsBuf: bSlice.equals(Buffer.from("world")),
        b64Eq: b64A.equals(b64B),
        spoofedGetterEq: bShort.equals(spoofedU8),
      };
    })()`,
    context,
  );
  assert.equal(res.descLocked, true);
  assert.equal(res.sameRef, true);
  assert.equal(res.equalBuf, true);
  assert.equal(res.diffFirst, false);
  assert.equal(res.diffLast, false);
  assert.equal(res.diffLen, false);
  assert.equal(res.emptyBuf, true);
  assert.equal(res.emptyU8, true);
  assert.equal(res.emptyVsNonEmpty, false);
  assert.equal(res.bufVsU8, true);
  assert.equal(res.bufVsU8Sub, true);
  assert.equal(res.bufVsU8Diff, false);
  assert.equal(res.subVsU8Sub, true);
  assert.equal(res.sliceVsBuf, true);
  assert.equal(res.b64Eq, true);
  assert.equal(res.spoofedGetterEq, true);

  // Invalid `other` arguments must throw TypeError (matching Node.js Buffer.prototype.equals).
  for (const expr of [
    "new Int8Array([1, 2])",
    "new Uint16Array([1, 2])",
    "new Uint8ClampedArray([1, 2])",
    "new DataView(new ArrayBuffer(2))",
    "[1, 2]",
    '"ab"',
    "null",
    "undefined",
    "{ length: 2, 0: 1, 1: 2 }",
    "Object.setPrototypeOf({}, Uint8Array.prototype)",
    'Object.defineProperty(new Int8Array([1, 2]), Symbol.toStringTag, { value: "Uint8Array" })',
  ]) {
    assert.throws(
      () => vm.runInContext(`Buffer.from([1, 2]).equals(${expr})`, context),
      (err) => err.name === "TypeError",
      `expected TypeError for equals(${expr})`,
    );
  }

  // Incompatible/spoofed receivers must throw TypeError.
  for (const recv of [
    "new Uint8Array([1, 2])",
    "Object.create(Buffer.prototype)",
    "Object.setPrototypeOf(new Uint8Array([1, 2]), Buffer.prototype)",
  ]) {
    assert.throws(
      () => vm.runInContext(`Buffer.prototype.equals.call(${recv}, Buffer.from([1, 2]))`, context),
      (err) => err.name === "TypeError",
      `expected TypeError for receiver ${recv}`,
    );
  }
});
