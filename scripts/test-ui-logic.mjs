import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import test from "node:test";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const WEB_DIR = path.resolve(__dirname, "..", "web");
const JS_DIR = path.join(WEB_DIR, "js");
const CSS_DIR = path.join(WEB_DIR, "css");

const JS_FILES = [
  "01_state.js",
  "02_api.js",
  "03_credentials.js",
  "04_metrics.js",
  "05_operations.js",
  "06_bootstrap.js",
];

function loadBundle() {
  return JS_FILES.map((name) => fs.readFileSync(path.join(JS_DIR, name), "utf8")).join("\n");
}

function countLines(text) {
  return text.replace(/\r?\n$/, "").split(/\r?\n/).length;
}

class FakeStorage {
  constructor(initial = {}) {
    this._map = new Map(Object.entries(initial));
  }
  getItem(key) {
    return this._map.has(key) ? this._map.get(key) : null;
  }
  setItem(key, value) {
    this._map.set(String(key), String(value));
  }
  removeItem(key) {
    this._map.delete(String(key));
  }
}

function createFakeElement(tag, id, htmlSinkCalls) {
  const listeners = new Map();
  const children = [];
  let textValue = "";

  const el = {
    tagName: tag.toUpperCase(),
    id: id || "",
    className: "",
    type: "",
    value: "",
    hidden: false,
    disabled: false,
    required: false,
    open: false,
    dataset: {},
    children,
    onclick: null,
    onsubmit: null,
    elements: {},
    get textContent() {
      return textValue;
    },
    set textContent(v) {
      textValue = v === null || v === undefined ? "" : String(v);
    },
    get innerHTML() {
      htmlSinkCalls.push(["get:innerHTML", el.tagName, el.id]);
      return "";
    },
    set innerHTML(v) {
      htmlSinkCalls.push(["set:innerHTML", el.tagName, el.id, String(v)]);
    },
    get outerHTML() {
      htmlSinkCalls.push(["get:outerHTML", el.tagName, el.id]);
      return "";
    },
    set outerHTML(v) {
      htmlSinkCalls.push(["set:outerHTML", el.tagName, el.id, String(v)]);
    },
    insertAdjacentHTML(...args) {
      htmlSinkCalls.push(["call:insertAdjacentHTML", el.tagName, el.id, ...args]);
    },
    append(...items) {
      for (const item of items) {
        if (item !== null && item !== undefined) children.push(item);
      }
    },
    replaceChildren(...items) {
      children.length = 0;
      for (const item of items) {
        if (item !== null && item !== undefined) children.push(item);
      }
    },
    addEventListener(type, fn) {
      if (!listeners.has(type)) listeners.set(type, []);
      listeners.get(type).push(fn);
    },
    dispatchEvent(type, event = {}) {
      for (const fn of listeners.get(type) || []) fn(event);
    },
    querySelector(selector) {
      if (selector === 'option[value="auto"]') {
        if (!el._autoOption) {
          el._autoOption = createFakeElement("option", "", htmlSinkCalls);
        }
        return el._autoOption;
      }
      return null;
    },
    querySelectorAll(selector) {
      const sel = String(selector || "").trim();
      const matchFn = (node) => {
        if (sel === "dialog") return node.tagName === "DIALOG";
        const attrMatch = sel.match(/^([a-z]*)?\[([a-z0-9_-]+)(?:="([^"]*)")?\]$/i);
        if (attrMatch) {
          const [, tagPart, attrName, attrVal] = attrMatch;
          if (tagPart && node.tagName !== tagPart.toUpperCase()) return false;
          if (attrName.startsWith("data-")) {
            const key = attrName.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
            if (!(key in node.dataset)) return false;
            return attrVal === undefined ? true : String(node.dataset[key]) === attrVal;
          }
          return attrVal === undefined ? Boolean(node[attrName]) : String(node[attrName]) === attrVal;
        }
        return node.tagName === sel.toUpperCase();
      };
      const out = [];
      const walk = (n) => {
        if (!n || !Array.isArray(n.children)) return;
        for (const c of n.children) {
          if (matchFn(c)) out.push(c);
          walk(c);
        }
      };
      walk(el);
      return out;
    },
    closest(selector) {
      const sel = String(selector || "").trim();
      const attrMatch = sel.match(/^([a-z]*)?\[([a-z0-9_-]+)(?:="([^"]*)")?\]$/i);
      if (attrMatch) {
        const [, tagPart, attrName, attrVal] = attrMatch;
        if (tagPart && el.tagName !== tagPart.toUpperCase()) return null;
        if (attrName.startsWith("data-")) {
          const key = attrName.slice(5).replace(/-([a-z])/g, (_, c) => c.toUpperCase());
          if (!(key in el.dataset)) return null;
          return attrVal === undefined || String(el.dataset[key]) === attrVal ? el : null;
        }
        return attrVal === undefined
          ? (el[attrName] ? el : null)
          : (String(el[attrName]) === attrVal ? el : null);
      }
      return el.tagName === sel.toUpperCase() ? el : null;
    },
    focus() {},
    reset() {},
    showModal() {
      el.open = true;
    },
    close() {
      el.open = false;
      el.dispatchEvent("close", {});
    },
  };
  return el;
}

function collectElements(root, predicate, out = []) {
  if (!root || typeof root !== "object") return out;
  if (predicate(root)) out.push(root);
  if (Array.isArray(root.children)) {
    for (const child of root.children) collectElements(child, predicate, out);
  }
  return out;
}

function findByClass(root, className) {
  return collectElements(root, (el) =>
    typeof el.className === "string" && el.className.split(/\s+/).includes(className),
  );
}

function findByTag(root, tagName) {
  const upper = tagName.toUpperCase();
  return collectElements(root, (el) => el.tagName === upper);
}

function allText(root) {
  const parts = [];
  collectElements(root, (el) => {
    if (el.textContent) parts.push(el.textContent);
    return false;
  });
  return parts.join(" ");
}

function createUISandbox({
  hash = "",
  pathname = "/",
  initialSession = {},
  initialLocal = {},
  fetchHandler = null,
} = {}) {
  const htmlSinkCalls = [];
  const fetchCalls = [];
  const replaceStateCalls = [];
  const timers = { intervals: [], timeouts: [] };

  const sessionStorage = new FakeStorage(initialSession);
  const localStorage = new FakeStorage(initialLocal);
  const byId = new Map();

  const makeEl = (tag, id) => {
    const el = createFakeElement(tag, id, htmlSinkCalls);
    if (id) byId.set(id, el);
    return el;
  };

  const dialogs = [
    makeEl("dialog", "create-dialog"),
    makeEl("dialog", "roots-dialog"),
    makeEl("dialog", "secret-dialog"),
    makeEl("dialog", "confirm-dialog"),
  ];

  const createIds = [
    ["button", "theme-toggle"],
    ["button", "logout"],
    ["section", "locked"],
    ["p", "login-message"],
    ["div", "workspace"],
    ["p", "runtime"],
    ["div", "diagnostics"],
    ["code", "endpoint"],
    ["button", "copy-endpoint"],
    ["span", "relay"],
    ["strong", "key-count"],
    ["strong", "task-count"],
    ["strong", "terminal-count"],
    ["button", "new-client"],
    ["section", "connect-section"],
    ["span", "connect-meta"],
    ["div", "connect-endpoints"],
    ["div", "clients"],
    ["div", "terminals"],
    ["div", "tasks"],
    ["span", "metrics-uptime"],
    ["button", "metrics-refresh"],
    ["button", "metrics-reset"],
    ["div", "metrics-kpi"],
    ["div", "metrics-breakdown"],
    ["div", "metrics-tools"],
    ["div", "metrics-friction"],
    ["span", "version"],
    ["label", "create-paths-field"],
    ["span", "create-paths-label"],
    ["span", "create-paths-help"],
    ["label", "target-label"],
    ["p", "create-error"],
    ["button", "issue-button"],
    ["h2", "roots-title"],
    ["label", "roots-paths-field"],
    ["span", "roots-paths-label"],
    ["span", "roots-paths-help"],
    ["p", "roots-error"],
    ["button", "roots-save"],
    ["textarea", "connection-config"],
    ["button", "copy-secret"],
    ["button", "copy-config"],
    ["h2", "confirm-title"],
    ["p", "confirm-body"],
    ["p", "confirm-error"],
    ["button", "confirm-cancel"],
    ["button", "confirm-accept"],
    ["div", "toast"],
  ];
  for (const [tag, id] of createIds) makeEl(tag, id);

  const clientForm = makeEl("form", "client-form");
  clientForm.elements = {
    label: makeEl("input", ""),
    principal: makeEl("input", ""),
    access: makeEl("select", ""),
    path_mode: makeEl("select", ""),
    prompt_mode: makeEl("select", ""),
    tool_surface: makeEl("select", ""),
    roots: makeEl("textarea", ""),
    default_cwd: makeEl("input", ""),
    days: makeEl("select", ""),
    target: makeEl("select", ""),
  };
  clientForm.elements.days.value = "30";
  clientForm.elements.target.value = "local";

  const rootsForm = makeEl("form", "roots-form");
  rootsForm.elements = {
    path_mode: makeEl("select", ""),
    prompt_mode: makeEl("select", ""),
    tool_surface: makeEl("select", ""),
    roots: makeEl("textarea", ""),
    default_cwd: makeEl("input", ""),
  };

  const documentElement = makeEl("html", "");
  const document = {
    hidden: false,
    documentElement,
    getElementById(id) {
      return byId.get(id) || null;
    },
    createElement(tag) {
      return createFakeElement(tag, "", htmlSinkCalls);
    },
    querySelectorAll(selector) {
      if (selector === "dialog") return dialogs;
      return [];
    },
    write(...args) {
      htmlSinkCalls.push(["call:document.write", ...args]);
    },
  };

  const location = { hash, pathname };
  const history = {
    replaceState(state, title, url) {
      replaceStateCalls.push({ state, title, url });
      if (typeof url === "string") {
        const idx = url.indexOf("#");
        location.pathname = idx >= 0 ? url.slice(0, idx) : url;
        location.hash = idx >= 0 ? url.slice(idx) : "";
      }
    },
  };

  const defaultFetch = async (url, options = {}) => {
    if (url === "/api/state") {
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            os: "linux",
            shell: "/bin/bash",
            default_cwd: "/workspace",
            local_mcp: "http://127.0.0.1:8787/mcp",
            version: "0.0.0-test",
            active_tasks: 0,
            active_terminals: 0,
            clients: [],
            tasks: [],
            terminals: [],
          }),
      };
    }
    if (url === "/api/metrics") {
      return {
        ok: true,
        status: 200,
        text: async () => JSON.stringify(null),
      };
    }
    return { ok: true, status: 200, text: async () => "{}" };
  };

  const fetch = async (url, options = {}) => {
    fetchCalls.push({ url, options });
    const handler = fetchHandler || defaultFetch;
    return handler(url, options);
  };

  const sandbox = {
    document,
    window: { matchMedia: () => ({ matches: false }) },
    sessionStorage,
    localStorage,
    location,
    history,
    fetch,
    navigator: { clipboard: { writeText: async () => {} } },
    URLSearchParams,
    Intl,
    Date,
    JSON,
    Math,
    Number,
    String,
    Array,
    Object,
    Promise,
    Error,
    encodeURIComponent,
    setTimeout(fn, ms) {
      const id = timers.timeouts.length + 1;
      timers.timeouts.push({ id, fn, ms, cleared: false });
      return id;
    },
    clearTimeout(id) {
      const entry = timers.timeouts.find((t) => t.id === id);
      if (entry) entry.cleared = true;
    },
    setInterval(fn, ms) {
      const id = timers.intervals.length + 1;
      timers.intervals.push({ id, fn, ms });
      return id;
    },
    clearInterval() {},
  };

  const context = vm.createContext(sandbox);
  vm.runInContext(loadBundle(), context, { filename: "app.js" });

  return {
    context,
    byId,
    document,
    sessionStorage,
    localStorage,
    location,
    history,
    fetchCalls,
    replaceStateCalls,
    htmlSinkCalls,
    timers,
    run(code) {
      return vm.runInContext(code, context);
    },
  };
}

async function flushAsync() {
  for (let i = 0; i < 20; i += 1) {
    await Promise.resolve();
  }
}

test("concatenated web/js/*.js bundle parses cleanly with zero syntax errors", () => {
  const bundle = loadBundle();
  assert.doesNotThrow(() => new vm.Script(bundle, { filename: "app.js" }));
});

test("static security & file-size hygiene audit for web/js and web/css", () => {
  const forbiddenPatterns = [
    ["innerHTML", /\binnerHTML\b/],
    ["outerHTML", /\bouterHTML\b/],
    ["insertAdjacentHTML", /\binsertAdjacentHTML\b/],
    ["document.write", /\bdocument\.write\b/],
    ["eval(", /\beval\s*\(/],
    ["new Function", /\bnew\s+Function\b/],
  ];

  for (const name of JS_FILES) {
    const src = fs.readFileSync(path.join(JS_DIR, name), "utf8");
    for (const [label, re] of forbiddenPatterns) {
      assert.equal(re.test(src), false, `Forbidden pattern "${label}" found in web/js/${name}`);
    }
    const lineCount = countLines(src);
    assert.ok(lineCount <= 300, `web/js/${name} has ${lineCount} lines (limit <= 300)`);
  }

  const cssFiles = fs.readdirSync(CSS_DIR).filter((f) => f.endsWith(".css")).sort();
  assert.ok(cssFiles.length > 0, "Expected at least one CSS file in web/css");
  for (const name of cssFiles) {
    const src = fs.readFileSync(path.join(CSS_DIR, name), "utf8");
    const lineCount = countLines(src);
    assert.ok(lineCount <= 350, `web/css/${name} has ${lineCount} lines (limit <= 350)`);
  }
});

test("pure formatters and policy helpers return expected values", async () => {
  const ui = createUISandbox();
  await flushAsync();

  assert.equal(ui.run("formatAccessLabel(['*'])"), "YOLO 全权限");
  assert.equal(ui.run("formatAccessLabel(['read','write','exec','terminal','tasks'])"), "全权限+终端");
  assert.equal(ui.run("formatAccessLabel(['read','write','exec','tasks'])"), "完整执行");
  assert.equal(ui.run("formatAccessLabel(['terminal'])"), "仅终端");
  assert.equal(ui.run("formatAccessLabel(['read','write'])"), "项目读写");
  assert.equal(ui.run("formatAccessLabel(['read'])"), "项目只读");

  assert.equal(ui.run("formatPromptModeLabel('code')"), "Code Mode");
  assert.equal(ui.run("formatPromptModeLabel('remote')"), "Remote");
  assert.equal(ui.run("formatPromptModeLabel('custom-mode')"), "custom-mode");

  assert.equal(ui.run("formatToolSurfaceLabel('split')"), "4-tool 拆分面");
  assert.equal(ui.run("formatToolSurfaceLabel('unified')"), "3-tool 统一面");
  assert.equal(ui.run("formatToolSurfaceLabel('legacy-surface')"), "legacy-surface");

  assert.equal(ui.run("effectivePathMode({ path_mode: 'all' })"), "all");
  assert.equal(ui.run("effectivePathMode({ path_mode: 'allow' })"), "allow");
  assert.equal(ui.run("effectivePathMode({ path_mode: 'deny' })"), "deny");
  assert.equal(ui.run("effectivePathMode({ denied_paths: ['/etc'] })"), "deny");
  assert.equal(ui.run("effectivePathMode({ roots: ['/repo'] })"), "allow");
  assert.equal(ui.run("effectivePathMode({})"), "allow");

  assert.deepEqual(
    JSON.parse(JSON.stringify(ui.run("parseRoots('  /a \\r\\n\\n  /b/c  \\r\\n   \\n/d')"))),
    ["/a", "/b/c", "/d"],
  );

  assert.equal(ui.run("formatDurationMs(42)"), "42 ms");
  assert.equal(ui.run("formatDurationMs(1550)"), "1.6 s");
  assert.equal(ui.run("formatDurationMs(65_000)"), "1m 5s");
  assert.equal(ui.run("formatDurationMs(3_720_000)"), "1h 2m");

  assert.equal(ui.run("formatPercent(0.7534)"), "75.3%");
  assert.equal(ui.run("formatPercent(NaN)"), "0.0%");
  assert.equal(ui.run("formatPercent(Infinity)"), "0.0%");

  assert.equal(ui.run("formatBytes(0)"), "0 B");
  assert.equal(ui.run("formatBytes(512)"), "512 B");
  assert.equal(ui.run("formatBytes(1023.6)"), "1.0 KiB");
  assert.equal(ui.run("formatBytes(1024)"), "1.0 KiB");
  assert.equal(ui.run("formatBytes(1536)"), "1.5 KiB");
  assert.equal(ui.run("formatBytes(1048576)"), "1.0 MiB");
  assert.equal(ui.run("formatBytes(1023.95 * 1024)"), "1.0 MiB");
  assert.equal(ui.run("formatBytes(1073741824)"), "1.0 GiB");
  assert.equal(ui.run("formatBytes(1023.95 * 1048576)"), "1.0 GiB");
  assert.equal(ui.run("formatBytes(1024 ** 4)"), "1024.0 GiB");
  assert.equal(ui.run("statusText.exited"), "已退出");
  assert.equal(ui.run("formatBytes(NaN)"), "0 B");
  assert.equal(ui.run("formatBytes(-42)"), "0 B");
  assert.equal(ui.run("formatBytes(Infinity)"), "0 B");
  assert.equal(ui.run("formatBytes(-Infinity)"), "0 B");
  assert.equal(ui.run("formatBytes(undefined)"), "0 B");

  const formattedTs = ui.run("formatTimestampMs(1700000000000)");
  assert.equal(typeof formattedTs, "string");
  assert.notEqual(formattedTs, "");
  assert.notEqual(formattedTs, "--");
});

test("renderClients renders empty state, badges, default_cwd chip, and revoked/expired states", async () => {
  const ui = createUISandbox();
  await flushAsync();

  ui.run("renderClients({ default_cwd: '/srv', clients: [] }, 1000)");
  const emptyBox = ui.byId.get("clients");
  assert.equal(findByClass(emptyBox, "empty").length, 1);

  ui.run(`renderClients({
    default_cwd: '/srv',
    clients: [
      {
        id: 'aaaaaaaa-1111',
        label: 'Active Agent',
        principal: 'agent-a',
        scopes: ['*'],
        path_mode: 'all',
        mode: 'code',
        surface: 'unified',
        default_cwd: '/work/proj',
        created_at: 200,
        expires_at: 5000,
        revoked: false,
      },
      {
        id: 'bbbbbbbb-2222',
        label: 'Expired Agent',
        principal: 'agent-b',
        scopes: ['read'],
        path_mode: 'allow',
        roots: ['/ro'],
        created_at: 100,
        expires_at: 999,
        revoked: false,
      },
      {
        id: 'cccccccc-3333',
        label: 'Revoked Agent',
        principal: 'agent-c',
        scopes: ['terminal'],
        path_mode: 'deny',
        denied_paths: ['/secret'],
        created_at: 300,
        expires_at: 9999,
        revoked: true,
      },
    ],
  }, 1000)`);

  const rows = findByClass(ui.byId.get("clients"), "client");
  assert.equal(rows.length, 3);

  // Active first (newest non-revoked)
  const activeText = allText(rows[0]);
  assert.match(activeText, /Active Agent/);
  assert.match(activeText, /默认目录: \/work\/proj/);
  assert.match(activeText, /Code Mode 模式/);
  assert.match(activeText, /3-tool 统一面/);
  assert.match(activeText, /YOLO 全权限/);
  assert.equal(findByClass(rows[0], "root-cwd").length, 1);

  // Expired second
  const expiredText = allText(rows[1]);
  assert.match(expiredText, /Expired Agent/);
  assert.match(expiredText, /已过期/);
  assert.match(expiredText, /项目只读/);

  // Revoked last, buttons disabled
  const revokedText = allText(rows[2]);
  assert.match(revokedText, /Revoked Agent/);
  assert.match(revokedText, /已撤销/);
  assert.match(revokedText, /黑名单屏蔽/);
  const revokedBtns = findByTag(rows[2], "button");
  assert.equal(revokedBtns.length, 3);
  assert.ok(revokedBtns.every((b) => b.disabled === true));
});

test("renderMetrics renders KPIs, sorted tool table, top error codes, reverse friction table, and null state", async () => {
  const ui = createUISandbox();
  await flushAsync();

  ui.run("renderMetrics(null)");
  assert.equal(ui.byId.get("metrics-uptime").textContent, "运行 --");
  assert.equal(findByClass(ui.byId.get("metrics-tools"), "empty").length, 1);
  assert.equal(findByClass(ui.byId.get("metrics-friction"), "empty").length, 1);

  ui.run(`renderMetrics({
    uptime_ms: 125_000,
    overall_success_rate: 0.9,
    avg_ops_per_cell: 3.5,
    occ_hit_rate: 0.75,
    outer_tools: {
      Exec: { calls: 10, errors: 1, total_duration_ms: 2000, max_duration_ms: 500 },
    },
    inner_ops: {
      read: { calls: 25, errors: 0, total_duration_ms: 500, max_duration_ms: 80, error_codes: {} },
      edit: {
        calls: 10,
        errors: 4,
        total_duration_ms: 1000,
        max_duration_ms: 300,
        error_codes: { occ_mismatch: 3, not_found: 1, perm_denied: 2, ignored_fourth: 1 },
      },
    },
    code_mode: {
      cells_total: 10,
      cells_completed: 9,
      cells_failed: 1,
      cells_yielded: 0,
      cells_cancelled: 0,
      output_truncated_cells: 1,
      inner_ops_total: 35,
    },
    ergonomics: {
      alias_rewrites: 2,
      bound_clamps: 1,
      shell_hints_emitted: 3,
      sandbox_tips_emitted: 1,
      read_many_budget_overflows: 0,
      occ_cache_hits: 3,
      occ_cache_misses: 1,
    },
    recent_friction: [
      { ts_ms: 1700000001000, principal: 'p-old', tool: 'read', code: 'old_err', duration_ms: 10 },
      { ts_ms: 1700000009000, principal: 'p-new', tool: 'edit', code: 'new_err', duration_ms: 25 },
    ],
  })`);

  assert.equal(ui.byId.get("metrics-uptime").textContent, "运行 2m 5s");

  const kpiCards = findByClass(ui.byId.get("metrics-kpi"), "metrics-kpi-card");
  assert.equal(kpiCards.length, 6);
  assert.match(allText(kpiCards[0]), /45/); // 10 + 25 + 10
  assert.match(allText(kpiCards[1]), /90\.0%/);
  assert.match(allText(kpiCards[2]), /3\.50/);
  assert.match(allText(kpiCards[3]), /0 B/);
  assert.match(allText(kpiCards[4]), /75\.0%/);
  assert.match(allText(kpiCards[5]), /7/); // 2 + 1 + 3 + 1

  const toolRows = findByTag(ui.byId.get("metrics-tools"), "tr");
  assert.equal(toolRows.length, 4); // header + 3 rows
  // Sorted by calls desc, then name asc: read (25), edit (10), Exec (10)
  assert.match(allText(toolRows[1]), /read/);
  assert.match(allText(toolRows[2]), /edit/);
  assert.match(allText(toolRows[3]), /Exec/);

  // Top 3 error codes on edit: occ_mismatch×3, perm_denied×2, ignored_fourth×1 (alphabetical tie-break)
  const editErrCodes = findByClass(toolRows[2], "metrics-err-code").map((e) => e.textContent);
  assert.deepEqual(editErrCodes, ["occ_mismatch×3", "perm_denied×2", "ignored_fourth×1"]);

  // Friction table in reverse chronological order (newest first)
  const frictionRows = findByTag(ui.byId.get("metrics-friction"), "tr");
  assert.equal(frictionRows.length, 3); // header + 2 rows
  assert.match(allText(frictionRows[1]), /p-new/);
  assert.match(allText(frictionRows[1]), /new_err/);
  assert.match(allText(frictionRows[2]), /p-old/);
  assert.match(allText(frictionRows[2]), /old_err/);
});

test("XSS payloads stay strictly in textContent across node and all renderers", async () => {
  const ui = createUISandbox();
  await flushAsync();

  const payloadImg = "<img src=x onerror=alert(1)>";
  const payloadScript = `"'><script>alert(1)</script>`;

  // node()
  const el = ui.context.node("span", "safe", payloadImg);
  assert.equal(el.textContent, payloadImg);
  assert.equal(el.children.length, 0);

  // renderClients()
  ui.run(`renderClients({
    default_cwd: '/safe',
    clients: [{
      id: 'id-xss-1',
      label: ${JSON.stringify(payloadImg)},
      principal: ${JSON.stringify(payloadScript)},
      scopes: ['*'],
      path_mode: 'all',
      default_cwd: ${JSON.stringify(payloadImg)},
      created_at: 100,
      revoked: false,
    }],
  }, 1000)`);

  // renderTasks()
  ui.run(`renderTasks({
    clients: [],
    tasks: [{
      task_id: 'task-1',
      tool: ${JSON.stringify(payloadScript)},
      cwd: ${JSON.stringify(payloadImg)},
      owner: ${JSON.stringify(payloadScript)},
      status: 'running',
    }],
  })`);

  // renderTerminals()
  ui.run(`renderTerminals({
    clients: [],
    terminals: [{
      terminal_id: 'term-12345678',
      program: ${JSON.stringify(payloadImg)},
      rows: 24,
      cols: 80,
      cwd: ${JSON.stringify(payloadScript)},
      owner: ${JSON.stringify(payloadImg)},
      state: 'running',
    }],
  })`);

  // renderMetrics()
  ui.run(`renderMetrics({
    uptime_ms: 1000,
    outer_tools: {},
    inner_ops: {
      [${JSON.stringify(payloadImg)}]: {
        calls: 1,
        errors: 1,
        total_duration_ms: 10,
        max_duration_ms: 10,
        error_codes: { [${JSON.stringify(payloadScript)}]: 1 },
      },
    },
    recent_friction: [{
      ts_ms: 1700000000000,
      principal: ${JSON.stringify(payloadImg)},
      tool: ${JSON.stringify(payloadScript)},
      code: ${JSON.stringify(payloadImg)},
      duration_ms: 5,
    }],
  })`);

  assert.equal(ui.htmlSinkCalls.length, 0, `HTML sink invoked: ${JSON.stringify(ui.htmlSinkCalls)}`);
  for (const id of ["clients", "tasks", "terminals", "metrics-tools", "metrics-friction"]) {
    const root = ui.byId.get(id);
    assert.equal(findByTag(root, "script").length, 0, `Unexpected <script> inside #${id}`);
    assert.equal(findByTag(root, "img").length, 0, `Unexpected <img> inside #${id}`);
  }
  assert.ok(allText(ui.byId.get("clients")).includes(payloadImg));
  assert.ok(allText(ui.byId.get("clients")).includes(payloadScript));
  assert.ok(allText(ui.byId.get("tasks")).includes(payloadScript));
  assert.ok(allText(ui.byId.get("terminals")).includes(payloadImg));
  assert.ok(allText(ui.byId.get("metrics-friction")).includes(payloadImg));
});

test("ticket extraction clears URL hash, calls /api/login, and persists session/csrf", async () => {
  const ui = createUISandbox({
    hash: "#ticket=secret123",
    pathname: "/ui",
    fetchHandler: async (url, options) => {
      if (url === "/api/login") {
        assert.equal(options.method, "POST");
        assert.deepEqual(JSON.parse(options.body), { ticket: "secret123" });
        return {
          ok: true,
          status: 200,
          text: async () => JSON.stringify({ session: "sess-abc", csrf: "csrf-xyz" }),
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            os: "linux",
            default_cwd: "/work",
            local_mcp: "http://127.0.0.1:8787/mcp",
            version: "0.0.0-test",
            active_tasks: 0,
            clients: [],
            tasks: [],
            terminals: [],
          }),
      };
    },
  });
  await flushAsync();

  assert.equal(ui.replaceStateCalls.length, 1);
  assert.deepEqual(ui.replaceStateCalls[0], { state: null, title: "", url: "/ui" });
  assert.equal(ui.location.hash, "");
  assert.equal(ui.sessionStorage.getItem("reach_session"), "sess-abc");
  assert.equal(ui.sessionStorage.getItem("reach_csrf"), "csrf-xyz");
  assert.equal(ui.fetchCalls[0].url, "/api/login");
});

test("CSRF and session headers are attached on POST and CSRF is omitted on GET", async () => {
  const ui = createUISandbox({
    initialSession: { reach_session: "sess-1", reach_csrf: "csrf-1" },
  });
  await flushAsync();

  ui.fetchCalls.length = 0;

  await ui.run("api('/api/state')");
  await ui.run("api('/api/metrics')");
  await ui.run("api('/api/metrics/reset', {})");
  await ui.run("api('/api/credentials', { label: 'test', scopes: ['*'] })");

  const byUrl = new Map(ui.fetchCalls.map((c) => [c.url, c.options]));

  assert.equal(byUrl.get("/api/state").headers["X-Reach-Session"], "sess-1");
  assert.equal("X-Reach-CSRF" in byUrl.get("/api/state").headers, false);

  assert.equal(byUrl.get("/api/metrics").headers["X-Reach-Session"], "sess-1");
  assert.equal("X-Reach-CSRF" in byUrl.get("/api/metrics").headers, false);

  assert.equal(byUrl.get("/api/metrics/reset").method, "POST");
  assert.equal(byUrl.get("/api/metrics/reset").headers["X-Reach-Session"], "sess-1");
  assert.equal(byUrl.get("/api/metrics/reset").headers["X-Reach-CSRF"], "csrf-1");

  assert.equal(byUrl.get("/api/credentials").method, "POST");
  assert.equal(byUrl.get("/api/credentials").headers["X-Reach-Session"], "sess-1");
  assert.equal(byUrl.get("/api/credentials").headers["X-Reach-CSRF"], "csrf-1");
});

test("401 locks UI and clears auth; setDialogError and withButtonLock manage errors and button state", async () => {
  const ui = createUISandbox({
    initialSession: { reach_session: "sess-live", reach_csrf: "csrf-live" },
    fetchHandler: async (url) => {
      if (url === "/api/protected") {
        return {
          ok: false,
          status: 401,
          text: async () => JSON.stringify({ error: "会话已过期" }),
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            os: "linux",
            default_cwd: "/work",
            local_mcp: "http://127.0.0.1:8787/mcp",
            version: "0.0.0-test",
            active_tasks: 0,
            clients: [],
            tasks: [],
            terminals: [],
          }),
      };
    },
  });
  await flushAsync();

  assert.equal(ui.byId.get("workspace").hidden, false);
  await assert.rejects(() => ui.run("api('/api/protected')"), /会话已过期/);
  assert.equal(ui.byId.get("workspace").hidden, true);
  assert.equal(ui.byId.get("locked").hidden, false);
  assert.equal(ui.byId.get("logout").hidden, true);
  assert.equal(ui.byId.get("login-message").textContent, "会话已过期");
  assert.equal(ui.sessionStorage.getItem("reach_session"), null);
  assert.equal(ui.sessionStorage.getItem("reach_csrf"), null);

  // withButtonLock + setDialogError
  const btn = ui.byId.get("issue-button");
  const errEl = ui.byId.get("create-error");
  ui.context.__testBtn = btn;
  await ui.run(`withButtonLock(__testBtn, async () => {
    throw new Error('boom validation');
  }, 'create-error')`);
  assert.equal(btn.disabled, false);
  assert.equal(errEl.hidden, false);
  assert.equal(errEl.textContent, "boom validation");

  await ui.run(`withButtonLock(__testBtn, async () => {}, 'create-error')`);
  assert.equal(btn.disabled, false);
  assert.equal(errEl.hidden, true);
  assert.equal(errEl.textContent, "");
});

test("renderMetrics renders v2.0 token efficiency, spill, dedent, edit_not_found, fallbacks, and zero-cell state", async () => {
  const ui = createUISandbox();
  await flushAsync();

  // Top-level v2.0 fields take precedence over nested code_mode / ergonomics values
  ui.run(`renderMetrics({
    uptime_ms: 5000,
    overall_success_rate: 0.95,
    avg_ops_per_cell: 4.0,
    occ_hit_rate: 0.8,
    output_bytes_total: 15360,
    avg_output_bytes_per_cell: 1536,
    spill_to_store_count: 3,
    spill_reads_count: 5,
    dedent_edit_hits: 4,
    edit_not_found_count: 2,
    outer_tools: { Exec: { calls: 10, errors: 0, total_duration_ms: 100, max_duration_ms: 20 } },
    inner_ops: {},
    code_mode: {
      cells_total: 10,
      cells_completed: 10,
      inner_ops_total: 40,
      output_bytes_total: 999,
      spill_to_store_count: 1,
      spill_reads_count: 1,
    },
    ergonomics: {
      alias_rewrites: 2,
      bound_clamps: 1,
      shell_hints_emitted: 1,
      sandbox_tips_emitted: 1,
      occ_cache_hits: 4,
      occ_cache_misses: 1,
      dedent_edit_hits: 1,
      edit_not_found_count: 0,
    },
    recent_friction: [],
  })`);

  const kpiCards = findByClass(ui.byId.get("metrics-kpi"), "metrics-kpi-card");
  assert.equal(kpiCards.length, 6);
  assert.match(allText(kpiCards[3]), /单 Cell 均出字节/);
  assert.match(allText(kpiCards[3]), /1\.5 KiB/);
  assert.match(allText(kpiCards[3]), /累计 15\.0 KiB · Spill 3\/5/);
  assert.match(allText(kpiCards[5]), /9/); // 2 + 1 + 1 + 1 + 4 (dedent)
  assert.match(allText(kpiCards[5]), /Dedent 4/);

  const breakdown = ui.byId.get("metrics-breakdown");
  const breakdownText = allText(breakdown);
  assert.match(breakdownText, /Code Mode Cell 与 Spill 分布/);
  assert.match(breakdownText, /Spill 落盘 3/);
  assert.match(breakdownText, /Spill 回读 5/);
  assert.match(breakdownText, /AI 友好度与编辑健康度/);
  assert.match(breakdownText, /Dedent 缩进自愈 4/);
  assert.match(breakdownText, /Edit 未命中 2/);
  assert.equal(breakdownText.includes("read_many 溢出"), false);

  const editNotFoundPill = findByClass(breakdown, "metrics-pill").find((el) =>
    el.textContent.includes("Edit 未命中 2"),
  );
  assert.ok(editNotFoundPill, "Expected Edit 未命中 pill");
  assert.ok(editNotFoundPill.className.split(/\s+/).includes("warn"));

  // Nested fallback when top-level fields are absent
  ui.run(`renderMetrics({
    uptime_ms: 1000,
    outer_tools: {},
    inner_ops: {},
    code_mode: {
      cells_total: 2,
      output_bytes_total: 2048,
      spill_to_store_count: 2,
      spill_reads_count: 1,
    },
    ergonomics: {
      dedent_edit_hits: 3,
      edit_not_found_count: 0,
    },
    recent_friction: [],
  })`);

  const fallbackCards = findByClass(ui.byId.get("metrics-kpi"), "metrics-kpi-card");
  assert.match(allText(fallbackCards[3]), /1\.0 KiB/); // 2048 / 2
  assert.match(allText(fallbackCards[3]), /累计 2\.0 KiB · Spill 2\/1/);
  assert.match(allText(fallbackCards[5]), /3/);
  assert.match(allText(fallbackCards[5]), /Dedent 3/);

  const zeroEditPill = findByClass(ui.byId.get("metrics-breakdown"), "metrics-pill").find((el) =>
    el.textContent.includes("Edit 未命中 0"),
  );
  assert.ok(zeroEditPill);
  assert.equal(zeroEditPill.className.split(/\s+/).includes("warn"), false);

  // Zero cells shows '--' for avg output bytes
  ui.run(`renderMetrics({
    uptime_ms: 1000,
    outer_tools: {},
    inner_ops: {},
    code_mode: { cells_total: 0 },
    ergonomics: {},
    recent_friction: [],
  })`);
  const zeroCards = findByClass(ui.byId.get("metrics-kpi"), "metrics-kpi-card");
  assert.equal(findByTag(zeroCards[3], "strong")[0].textContent, "--");

  // Top-level 0 beats nested non-zero, and blank avg_output_bytes_per_cell falls back to total/cells
  ui.run(`renderMetrics({
    uptime_ms: 1000,
    output_bytes_total: 4096,
    avg_output_bytes_per_cell: "   ",
    spill_to_store_count: 0,
    edit_not_found_count: 0,
    outer_tools: {},
    inner_ops: {},
    code_mode: { cells_total: 2, spill_to_store_count: 9 },
    ergonomics: { edit_not_found_count: 7 },
    recent_friction: {},
  })`);
  const edgeCards = findByClass(ui.byId.get("metrics-kpi"), "metrics-kpi-card");
  assert.match(allText(edgeCards[3]), /2\.0 KiB/);
  assert.match(allText(edgeCards[3]), /Spill 0\/0/);
  assert.match(allText(ui.byId.get("metrics-breakdown")), /Edit 未命中 0/);
});

test("renderTerminals supports p_* unified IDs, PTY/PIPE badges, fallbacks, and XSS safety", async () => {
  const ui = createUISandbox();
  await flushAsync();

  const xssPayload = `<img src=x onerror=alert(1)>`;
  ui.run(`renderTerminals({
    clients: [{ principal: 'dev', label: 'Dev Agent' }],
    terminals: [
      {
        id: 'p_abcdef1234567890',
        terminal_id: '11111111-2222-3333-4444-555555555555',
        pty: true,
        program: 'pwsh',
        rows: 24,
        cols: 80,
        cwd: '/repo',
        owner: 'dev',
        state: 'running',
      },
      {
        id: 'p_pipe9876543210',
        terminal_id: 'aaaaaaaa-bbbb-cccc-dddd-eeeeeeeeeeee',
        pty: false,
        program: 'python3',
        cwd: '/repo',
        owner: 'dev',
        state: 'running',
      },
      {
        terminal_id: '99999999-8888-7777-6666-555555555555',
        pty: true,
        rows: 0,
        cols: 0,
        program: ${JSON.stringify(xssPayload)},
        cwd: '/repo',
        owner: ${JSON.stringify(xssPayload)},
        state: 'exited',
      },
      {
        pty: false,
        rows: 24,
        cols: 80,
        program: 'worker',
        cwd: '/repo',
        owner: 'dev',
        state: 'running',
      },
    ],
  })`);

  const rows = findByClass(ui.byId.get("terminals"), "task");
  assert.equal(rows.length, 4);

  // PTY row with dimensions and p_* ID
  assert.match(allText(rows[0]), /pwsh \[PTY 24x80\]/);
  assert.match(allText(rows[0]), /Dev Agent · p_abcdef12/);
  const btn0 = findByTag(rows[0], "button")[0];
  assert.equal(btn0.dataset.id, "p_abcdef1234567890");
  assert.equal(btn0.disabled, false);

  // PIPE row
  assert.match(allText(rows[1]), /python3 \[PIPE\]/);
  assert.match(allText(rows[1]), /Dev Agent · p_pipe9876/);
  const btn1 = findByTag(rows[1], "button")[0];
  assert.equal(btn1.dataset.id, "p_pipe9876543210");

  // Legacy row without id or rows/cols + XSS payload
  assert.ok(allText(rows[2]).includes(`${xssPayload} [PTY]`));
  assert.ok(allText(rows[2]).includes("99999999"));
  const btn2 = findByTag(rows[2], "button")[0];
  assert.equal(btn2.dataset.id, "99999999-8888-7777-6666-555555555555");
  assert.equal(btn2.disabled, true);

  // Pipe row with non-zero rows/cols still renders [PIPE]; missing ID disables close button
  assert.match(allText(rows[3]), /worker \[PIPE\]/);
  const btn3 = findByTag(rows[3], "button")[0];
  assert.equal(btn3.dataset.id, "");
  assert.equal(btn3.disabled, true);

  assert.equal(ui.htmlSinkCalls.length, 0);
  assert.equal(findByTag(ui.byId.get("terminals"), "img").length, 0);
});

test("renderDiagnostics shows engine-neutral 活跃 Cell and v2.0 tool surface labels", async () => {
  const ui = createUISandbox();
  await flushAsync();

  ui.run(`renderDiagnostics({
    effective_mode: 'code',
    effective_surface: 'unified',
    active_cells: 3,
  })`);

  const diagText = allText(ui.byId.get("diagnostics"));
  assert.match(diagText, /活跃 Cell: 3/);
  assert.equal(diagText.includes("V8 单元"), false);
  assert.match(diagText, /工具面: 3-tool 统一面/);

  ui.run(`renderDiagnostics({ effective_surface: 'split', active_cells: 0 })`);
  const zeroDiag = allText(ui.byId.get("diagnostics"));
  assert.match(zeroDiag, /活跃 Cell: 0/);
  assert.match(zeroDiag, /工具面: 4-tool 拆分面/);
});

test("T2-1: in-flight /api/state response after locked() does not reopen workspace or rewrite csrf", async () => {
  let resolveState;
  const ui = createUISandbox({
    initialSession: { reach_session: "sess-1", reach_csrf: "csrf-1" },
    fetchHandler: async (url) => {
      if (url === "/api/state") {
        return new Promise((resolve) => {
          resolveState = () =>
            resolve({
              ok: true,
              status: 200,
              text: async () =>
                JSON.stringify({
                  os: "linux",
                  default_cwd: "/work",
                  local_mcp: "http://127.0.0.1:8787/mcp",
                  version: "2.0.2",
                  active_tasks: 0,
                  active_terminals: 0,
                  csrf: "stale-csrf",
                  clients: [],
                  tasks: [],
                  terminals: [],
                }),
            });
        });
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({}) };
    },
  });

  await flushAsync();
  ui.run(`locked('已退出')`);
  assert.equal(ui.byId.get("workspace").hidden, true);
  assert.equal(ui.byId.get("locked").hidden, false);
  assert.equal(ui.sessionStorage.getItem("reach_csrf"), null);

  resolveState();
  await flushAsync();

  assert.equal(ui.byId.get("workspace").hidden, true);
  assert.equal(ui.byId.get("locked").hidden, false);
  assert.equal(ui.sessionStorage.getItem("reach_csrf"), null);
});

test("T2-2: refresh({ force: true }) queues a follow-up fetch when a poll is already in flight", async () => {
  let stateCalls = 0;
  let releaseFirst;
  const ui = createUISandbox({
    initialSession: { reach_session: "sess-1", reach_csrf: "csrf-1" },
    fetchHandler: async (url) => {
      if (url === "/api/state") {
        stateCalls += 1;
        const callNum = stateCalls;
        if (callNum === 1) {
          return new Promise((resolve) => {
            releaseFirst = () =>
              resolve({
                ok: true,
                status: 200,
                text: async () =>
                  JSON.stringify({
                    os: "linux",
                    default_cwd: "/work",
                    local_mcp: "http://127.0.0.1:8787/mcp",
                    version: "2.0.2",
                    active_tasks: 1,
                    active_terminals: 0,
                    clients: [],
                    tasks: [],
                    terminals: [],
                  }),
              });
          });
        }
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              os: "linux",
              default_cwd: "/work",
              local_mcp: "http://127.0.0.1:8787/mcp",
              version: "2.0.2",
              active_tasks: 0,
              active_terminals: 0,
              clients: [],
              tasks: [],
              terminals: [],
            }),
        };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({ outer_tools: {}, inner_ops: {} }) };
    },
  });

  await flushAsync();
  assert.equal(stateCalls, 1);

  const forcedPromise = ui.run(`refresh({ force: true })`);
  releaseFirst();
  await forcedPromise;
  await flushAsync();

  assert.equal(stateCalls, 2);
  assert.equal(String(ui.byId.get("task-count").textContent), "0");
});

test("T2-3: out-of-order /api/metrics does not overwrite newer result and errors show toast", async () => {
  const resolvers = [];
  const ui = createUISandbox({
    initialSession: { reach_session: "sess-1", reach_csrf: "csrf-1" },
    fetchHandler: async (url) => {
      if (url === "/api/metrics") {
        return new Promise((resolve) => {
          resolvers.push(resolve);
        });
      }
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            os: "linux",
            default_cwd: "/work",
            local_mcp: "http://127.0.0.1:8787/mcp",
            version: "2.0.2",
            active_tasks: 0,
            active_terminals: 0,
            clients: [],
            tasks: [],
            terminals: [],
          }),
      };
    },
  });

  await flushAsync();
  // First metrics call started by bootstrap refresh()
  const p2 = ui.run(`refreshMetrics()`);
  assert.ok(resolvers.length >= 2);

  // Resolve newer call first with uptime 2000ms
  resolvers[1]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ uptime_ms: 2000, outer_tools: {}, inner_ops: {} }),
  });
  await p2;
  await flushAsync();
  assert.match(ui.byId.get("metrics-uptime").textContent, /2\.0 s/);

  // Resolve older call later with uptime 9000ms; must be ignored
  resolvers[0]({
    ok: true,
    status: 200,
    text: async () => JSON.stringify({ uptime_ms: 9000, outer_tools: {}, inner_ops: {} }),
  });
  await flushAsync();
  assert.match(ui.byId.get("metrics-uptime").textContent, /2\.0 s/);

  // Metrics failure surfaces toast instead of being swallowed
  const uiErr = createUISandbox({
    initialSession: { reach_session: "sess-1", reach_csrf: "csrf-1" },
    fetchHandler: async (url) => {
      if (url === "/api/metrics") {
        return {
          ok: false,
          status: 500,
          text: async () => JSON.stringify({ error: "boom" }),
        };
      }
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            os: "linux",
            default_cwd: "/work",
            local_mcp: "http://127.0.0.1:8787/mcp",
            version: "2.0.2",
            active_tasks: 0,
            active_terminals: 0,
            clients: [],
            tasks: [],
            terminals: [],
          }),
      };
    },
  });
  await flushAsync();
  assert.equal(uiErr.byId.get("toast").hidden, false);
  assert.match(uiErr.byId.get("toast").textContent, /指标加载失败/);
});

test("T2-7: renderTerminals disables close button and shows 关闭中 when state is closing", async () => {
  const ui = createUISandbox();
  await flushAsync();

  ui.run(`renderTerminals({
    clients: [{ principal: 'alice', label: 'Alice' }],
    terminals: [{
      id: 'p_closing123',
      owner: 'alice',
      pty: true,
      cwd: '/work',
      program: 'bash',
      state: 'closing',
      rows: 24,
      cols: 80,
    }],
  })`);

  const rows = findByClass(ui.byId.get("terminals"), "task");
  assert.equal(rows.length, 1);
  const btn = findByTag(rows[0], "button")[0];
  assert.equal(btn.disabled, true);
  assert.equal(btn.textContent, "关闭中");
});

test("R1-E-1: stale 401 from previous authEpoch does not lock newly logged-in session", async () => {
  let resolveStale;
  const ui = createUISandbox({
    initialSession: { reach_session: "old-sess", reach_csrf: "old-csrf" },
    fetchHandler: (path) => {
      if (path === "/api/metrics") {
        return new Promise((resolve) => {
          resolveStale = () =>
            resolve({
              ok: false,
              status: 401,
              text: async () => JSON.stringify({ error: "expired old session" }),
            });
        });
      }
      return {
        ok: true,
        status: 200,
        text: async () =>
          JSON.stringify({
            os: "linux",
            default_cwd: "/work",
            local_mcp: "http://127.0.0.1:8787/mcp",
            version: "2.0.2",
            active_tasks: 0,
            active_terminals: 0,
            clients: [],
            tasks: [],
            terminals: [],
          }),
      };
    },
  });
  await flushAsync();
  ui.run("void refreshMetrics();");
  // Simulate re-login advancing authEpoch while old /api/metrics request is still in flight.
  ui.run("resetPollState(); saveStoredAuth('new-sess', 'new-csrf'); $('workspace').hidden = false; $('locked').hidden = true;");
  assert.equal(typeof resolveStale, "function");
  resolveStale();
  await flushAsync();
  assert.equal(ui.byId.get("locked").hidden, true);
  assert.equal(ui.byId.get("workspace").hidden, false);
});

test("R1-E-2: resetPollState clears refreshing so post-relogin refresh executes immediately", async () => {
  let resolveOld;
  let stateCalls = 0;
  const ui = createUISandbox({
    initialSession: { reach_session: "s1", reach_csrf: "c1" },
    fetchHandler: (path) => {
      if (path === "/api/state") {
        stateCalls += 1;
        if (stateCalls === 1) {
          return new Promise((resolve) => {
            resolveOld = () =>
              resolve({
                ok: true,
                status: 200,
                text: async () => JSON.stringify({ clients: [], tasks: [], terminals: [] }),
              });
          });
        }
        return {
          ok: true,
          status: 200,
          text: async () =>
            JSON.stringify({
              os: "linux",
              default_cwd: "/work",
              local_mcp: "http://127.0.0.1:8787/mcp",
              version: "2.0.2",
              active_tasks: 0,
              active_terminals: 0,
              clients: [],
              tasks: [],
              terminals: [],
            }),
        };
      }
      return { ok: true, status: 200, text: async () => JSON.stringify({}) };
    },
  });
  await flushAsync();
  assert.equal(stateCalls, 1);
  // Relogin while first refresh() is still pending.
  ui.run("resetPollState(); saveStoredAuth('s2', 'c2');");
  await ui.run("refresh({ force: true })");
  assert.equal(stateCalls, 2);
  // Resolving stale request afterward must not corrupt state.
  resolveOld();
  await flushAsync();
});

test("v3.1 connect status: hides section when connect is null and renders multi-endpoint / stale / XSS safely", () => {
  const ui = createUISandbox();
  const baseState = {
    os: "linux",
    default_cwd: "/work",
    local_mcp: "http://127.0.0.1:42373/mcp",
    version: "3.0.0",
    active_tasks: 0,
    active_terminals: 0,
    clients: [],
    tasks: [],
    terminals: [],
  };

  // 1. connect === null -> hidden and empty
  ui.run(`render(${JSON.stringify({ ...baseState, connect: null })});`);
  assert.equal(ui.byId.get("connect-section").hidden, true);
  assert.equal(ui.byId.get("connect-endpoints").children.length, 0);
  assert.equal(ui.htmlSinkCalls.length, 0);

  // 2. Multi-endpoint online snapshot with XSS payloads
  const xssName = '<img src=x onerror="alert(1)">';
  const xssDetail = '<script>evil()</script> connection reset';
  const liveSnap = {
    ...baseState,
    connect: {
      version: 1,
      pid: 4242,
      updated_at_unix: 1700000000,
      age_secs: 5,
      stale: false,
      target: "127.0.0.1:42373",
      endpoints: [
        { name: "hk-relay", kind: "relay", state: "connected", detail: null, reconnects: 1 },
        { name: xssName, kind: "tls", state: "reconnecting", detail: xssDetail, reconnects: 7 },
      ],
    },
  };
  ui.run(`render(${JSON.stringify(liveSnap)});`);
  assert.equal(ui.byId.get("connect-section").hidden, false);
  assert.match(ui.byId.get("connect-meta").textContent, /在线快照.*PID 4242.*5s/);
  assert.equal(ui.byId.get("connect-meta").className, "refresh-note");
  const rows = ui.byId.get("connect-endpoints").children;
  assert.equal(rows.length, 2);
  const fullText = allText(ui.byId.get("connect-endpoints"));
  assert.ok(fullText.includes("hk-relay [relay]"));
  assert.ok(fullText.includes(`${xssName} [tls]`));
  assert.ok(fullText.includes(xssDetail));
  assert.ok(fullText.includes("重连 7 次"));
  assert.equal(ui.htmlSinkCalls.length, 0, "renderConnect must never touch HTML sinks");

  // 3. Stale snapshot marks warning class and stale text
  const staleSnap = {
    ...baseState,
    connect: {
      version: 1,
      pid: 4242,
      updated_at_unix: 1700000000,
      age_secs: 185,
      stale: true,
      target: "127.0.0.1:42373",
      endpoints: [
        { name: "office-ssh", kind: "ssh", state: "connected", detail: null, reconnects: 0 },
      ],
    },
  };
  ui.run(`render(${JSON.stringify(staleSnap)});`);
  assert.equal(ui.byId.get("connect-section").hidden, false);
  assert.match(ui.byId.get("connect-meta").textContent, /stale/);
  assert.ok(ui.byId.get("connect-meta").className.includes("connect-stale"));
  assert.ok(allText(ui.byId.get("connect-endpoints")).includes("状态快照超时未更新"));
  assert.equal(ui.htmlSinkCalls.length, 0);

  // 4. Undefined connect / empty endpoints / XSS in kind & state
  ui.run(`render(${JSON.stringify({ ...baseState })});`);
  assert.equal(ui.byId.get("connect-section").hidden, true);
  ui.run(`render(${JSON.stringify({
    ...baseState,
    connect: { version: 1, pid: 1, updated_at_unix: 1, age_secs: 0, stale: false, target: "127.0.0.1:42373", endpoints: [] },
  })});`);
  assert.equal(ui.byId.get("connect-section").hidden, false);
  assert.ok(allText(ui.byId.get("connect-endpoints")).includes("未配置任何连接器端点"));
  ui.run(`render(${JSON.stringify({
    ...baseState,
    connect: {
      version: 1, pid: 1, updated_at_unix: 1, age_secs: 0, stale: false, target: "127.0.0.1:42373",
      endpoints: [{ name: "ep", kind: "<svg/onload=alert(1)>", state: "<b onclick=x>", reconnects: -5 }],
    },
  })});`);
  assert.ok(allText(ui.byId.get("connect-endpoints")).includes("重连 0 次"));
  assert.equal(ui.htmlSinkCalls.length, 0);
});
