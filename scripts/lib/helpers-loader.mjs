import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
export const JS_DIR = path.resolve(
  __dirname,
  "..",
  "..",
  "crates",
  "reach-core",
  "src",
  "code_mode",
  "js",
);

export const MODULE_FILES = [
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

const actualJsFiles = fs
  .readdirSync(JS_DIR)
  .filter((name) => name.endsWith(".js"))
  .sort();
assert.deepEqual(
  [...MODULE_FILES].sort(),
  actualJsFiles,
  "MODULE_FILES in scripts/lib/helpers-loader.mjs must cover every file in crates/reach-core/src/code_mode/js",
);

export const HELPER_SOURCE = MODULE_FILES.map((name) =>
  fs.readFileSync(path.join(JS_DIR, name), "utf8"),
).join("\n");

export function loadConcatenatedHelpers() {
  return HELPER_SOURCE;
}
