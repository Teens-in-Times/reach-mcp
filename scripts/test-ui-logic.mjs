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
    querySelectorAll() {
      return [];
    },
    closest() {
      return null;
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

  assert.equal(ui.run("formatToolSurfaceLabel('split')"), "5-tool 拆分面");
  assert.equal(ui.run("formatToolSurfaceLabel('unified')"), "4-tool 统一面");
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
  assert.match(activeText, /4-tool 统一面/);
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
  assert.equal(kpiCards.length, 5);
  assert.match(allText(kpiCards[0]), /45/); // 10 + 25 + 10
  assert.match(allText(kpiCards[1]), /90\.0%/);
  assert.match(allText(kpiCards[2]), /3\.50/);
  assert.match(allText(kpiCards[3]), /75\.0%/);
  assert.match(allText(kpiCards[4]), /7/); // 2 + 1 + 3 + 1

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
