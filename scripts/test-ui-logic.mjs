import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import test from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT_DIR = path.resolve(__dirname, "..");
const WEB_DIR = path.join(ROOT_DIR, "web");
const JS_DIR = path.join(WEB_DIR, "js");
const CSS_DIR = path.join(WEB_DIR, "css");
const ASSETS_RS = path.join(ROOT_DIR, "crates", "reach-core", "src", "admin", "assets.rs");

const JS_LINE_BUDGET = 1600;
const CSS_LINE_BUDGET = 1600;

function listFiles(dir, ext) {
  return fs
    .readdirSync(dir)
    .filter((f) => f.endsWith(ext))
    .sort();
}

function countLines(text) {
  return text.replace(/\r?\n$/, "").split(/\r?\n/).length;
}

function createFakeDom() {
  const htmlSinks = [];
  const byId = new Map();

  function makeNode(tag, id = "") {
    const attrs = new Map();
    const listeners = new Map();
    const children = [];
    let textVal = "";

    const el = {
      tagName: tag.toUpperCase(),
      id,
      className: "",
      type: "",
      value: "",
      checked: false,
      hidden: false,
      disabled: false,
      open: false,
      dataset: {},
      scrollTop: 0,
      scrollHeight: 120,
      children,
      onsubmit: null,
      get textContent() {
        if (children.length === 0) return textVal;
        return children.map((c) => (typeof c === "string" ? c : c.textContent)).join("");
      },
      set textContent(v) {
        children.length = 0;
        textVal = v == null ? "" : String(v);
      },
      get innerHTML() {
        htmlSinks.push(["get:innerHTML", tag, id]);
        return "";
      },
      set innerHTML(v) {
        htmlSinks.push(["set:innerHTML", tag, id, String(v)]);
      },
      get outerHTML() {
        htmlSinks.push(["get:outerHTML", tag, id]);
        return "";
      },
      set outerHTML(v) {
        htmlSinks.push(["set:outerHTML", tag, id, String(v)]);
      },
      insertAdjacentHTML(...args) {
        htmlSinks.push(["call:insertAdjacentHTML", tag, id, ...args]);
      },
      setAttribute(k, v) {
        attrs.set(k, String(v));
        if (k === "id") {
          el.id = String(v);
          byId.set(el.id, el);
        }
      },
      getAttribute(k) {
        return attrs.has(k) ? attrs.get(k) : null;
      },
      append(...items) {
        for (const item of items) {
          if (item != null) children.push(item);
        }
      },
      replaceChildren(...items) {
        children.length = 0;
        for (const item of items) {
          if (item != null) children.push(item);
        }
      },
      addEventListener(type, fn) {
        if (!listeners.has(type)) listeners.set(type, []);
        listeners.get(type).push(fn);
      },
      click() {
        for (const fn of listeners.get("click") || []) fn({ target: el, currentTarget: el, preventDefault() {} });
      },
      change(val) {
        if (typeof val === "boolean") el.checked = val;
        else el.value = val;
        for (const fn of listeners.get("change") || []) fn({ target: el, currentTarget: el, preventDefault() {} });
      },
      input(val) {
        el.value = val;
        for (const fn of listeners.get("input") || []) fn({ target: el, currentTarget: el, preventDefault() {} });
      },
      async submit() {
        for (const fn of listeners.get("submit") || []) await fn({ target: el, currentTarget: el, preventDefault() {} });
      },
      showModal() {
        el.open = true;
      },
      close() {
        el.open = false;
      },
      reset() {},
    };
    if (id) byId.set(id, el);
    return el;
  }

  const documentElement = makeNode("html");
  const document = {
    documentElement,
    readyState: "complete",
    createElement(tag) {
      return makeNode(tag);
    },
    createElementNS(_ns, tag) {
      return makeNode(tag);
    },
    createTextNode(str) {
      return { tagName: "#TEXT", textContent: String(str) };
    },
    getElementById(id) {
      return byId.get(id) || null;
    },
    querySelectorAll() {
      return [];
    },
    addEventListener() {},
    write(...args) {
      htmlSinks.push(["call:document.write", ...args]);
    },
    writeln(...args) {
      htmlSinks.push(["call:document.writeln", ...args]);
    },
  };

  // Pre-register shell IDs from index.html
  for (const id of [
    "locked",
    "workspace",
    "logout",
    "login-message",
    "theme-toggle",
    "restart-banner",
    "restart-banner-detail",
    "banner-restart-btn",
    "banner-dismiss-btn",
    "tab-btn-overview",
    "tab-btn-credentials",
    "tab-btn-connect",
    "tab-btn-runtime",
    "tab-btn-settings",
    "badge-credentials",
    "badge-connect",
    "badge-runtime",
    "panel-overview",
    "panel-credentials",
    "panel-connect",
    "panel-runtime",
    "panel-settings",
    "issue-dialog",
    "issue-form",
    "token-dialog",
    "token-dialog-body",
    "policy-dialog",
    "policy-form",
    "endpoint-dialog",
    "endpoint-form",
    "confirm-dialog",
    "confirm-dialog-title",
    "confirm-dialog-message",
    "confirm-ok-btn",
    "confirm-cancel-btn",
    "confirm-close-btn",
    "topbar-title",
    "topbar-subtitle",
    "topbar-live-text",
    "sidebar-version",
    "sidebar-host-label",
    "sidebar-sync-text",
    "toast",
  ]) {
    makeNode(id.includes("dialog") ? "dialog" : "div", id);
  }

  return { document, byId, htmlSinks };
}

function collectText(node) {
  if (!node) return "";
  if (typeof node === "string") return node;
  if (!Array.isArray(node.children) || node.children.length === 0) return node.textContent || "";
  const hasInlineText = node.children.some((c) => c && (c.tagName === "#TEXT" || c.tagName === "MARK"));
  return node.children.map(collectText).join(hasInlineText ? "" : " ");
}

let esmTempDir = null;
function ensureEsmSandbox() {
  if (esmTempDir) return esmTempDir;
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "reach-ui-esm-"));
  fs.writeFileSync(path.join(dir, "package.json"), JSON.stringify({ type: "module" }), "utf8");
  for (const file of listFiles(JS_DIR, ".js")) {
    fs.copyFileSync(path.join(JS_DIR, file), path.join(dir, file));
  }
  esmTempDir = dir;
  return dir;
}

test.after(() => {
  if (esmTempDir) {
    fs.rmSync(esmTempDir, { recursive: true, force: true });
    esmTempDir = null;
  }
});

async function importWebModule(relPath) {
  const dir = ensureEsmSandbox();
  return import(pathToFileURL(path.join(dir, relPath)).href);
}

test("fitness: all web/js/*.js <= 1800 lines, all web/css/*.css <= 1800 lines, zero HTML sinks, zero ssh_mcp/tunnelStateText, all whitelisted", () => {
  const jsFiles = listFiles(JS_DIR, ".js");
  const cssFiles = listFiles(CSS_DIR, ".css");
  const assetsRs = fs.readFileSync(ASSETS_RS, "utf8");
  const indexHtml = fs.readFileSync(path.join(WEB_DIR, "index.html"), "utf8");

  assert.ok(jsFiles.length >= 10, `expected modular ESM files, found ${jsFiles.length}`);
  assert.ok(cssFiles.length >= 4, `expected modular CSS files, found ${cssFiles.length}`);
  assert.ok(indexHtml.includes('<script type="module" src="/web/js/app.js"></script>'));
  assert.ok(indexHtml.includes('id="policy-max-output-tokens"'), "policy-dialog must include #policy-max-output-tokens");
  assert.ok(!/\sstyle\s*=/.test(indexHtml), "index.html must not contain inline style attributes (CSP style-src 'self')");
  assert.ok(!indexHtml.includes("ssh_mcp"));
  assert.ok(!indexHtml.includes("tunnelStateText"));
  assert.ok(!indexHtml.includes('name="remote"'));

  const sinkPattern = /\b(innerHTML|outerHTML|insertAdjacentHTML|document\.write|document\.writeln)\b/;
  const inlineStylePattern = /(\bstyle\s*:|\.style\b|setAttribute\(\s*["']style["'])/;

  for (const file of jsFiles) {
    const content = fs.readFileSync(path.join(JS_DIR, file), "utf8");
    const lines = countLines(content);
    assert.ok(lines <= JS_LINE_BUDGET, `web/js/${file} has ${lines} lines (limit ${JS_LINE_BUDGET})`);
    assert.ok(!sinkPattern.test(content), `web/js/${file} contains forbidden HTML sink`);
    assert.ok(!inlineStylePattern.test(content), `web/js/${file} contains inline style incompatible with CSP style-src 'self'`);
    assert.ok(!content.includes("ssh_mcp"), `web/js/${file} contains legacy ssh_mcp`);
    assert.ok(!content.includes("tunnelStateText"), `web/js/${file} contains legacy tunnelStateText`);
    assert.ok(assetsRs.includes(`"${file}"`), `web/js/${file} must be whitelisted in admin/assets.rs`);
  }

  for (const file of cssFiles) {
    const content = fs.readFileSync(path.join(CSS_DIR, file), "utf8");
    const lines = countLines(content);
    assert.ok(lines <= CSS_LINE_BUDGET, `web/css/${file} has ${lines} lines (limit ${CSS_LINE_BUDGET})`);
    assert.ok(assetsRs.includes(`"${file}"`), `web/css/${file} must be whitelisted in admin/assets.rs`);
  }
});

test("state & credentials: 3-tier presets, short TTLs, and issue payload without legacy remote", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { SCOPE_PRESETS, TTL_PRESETS, classifyScopePreset, parseTabFromHash } = await importWebModule("state.js");
  const { buildIssuePayload } = await importWebModule("tab_credentials.js");

  assert.deepEqual(SCOPE_PRESETS.full.scopes, ["*"]);
  assert.deepEqual(SCOPE_PRESETS.write.scopes, ["read", "write"]);
  assert.deepEqual(SCOPE_PRESETS.read.scopes, ["read"]);
  assert.deepEqual(
    TTL_PRESETS.map((t) => t.seconds),
    [900, 3600, 86400, 2592000, 7776000, 31536000],
  );
  assert.equal(classifyScopePreset(["*"]), "full");
  assert.equal(classifyScopePreset(["read", "write"]), "write");
  assert.equal(classifyScopePreset(["read"]), "read");
  assert.equal(parseTabFromHash("#connect"), "connect");
  assert.equal(parseTabFromHash("#ticket=abc"), "overview");
  assert.equal(parseTabFromHash("#unknown"), "overview");

  const payload = buildIssuePayload({
    label: "Short Claude",
    preset: "write",
    ttl_seconds: "900",
    path_mode: "allow",
    paths: "/workspace/a\n/workspace/b",
    mode: "remote",
    surface: "unified",
  });
  assert.equal(payload.preset, "write");
  assert.equal(payload.ttl_seconds, 900);
  assert.deepEqual(payload.roots, ["/workspace/a", "/workspace/b"]);
  assert.equal(payload.mode, "remote");
  assert.equal(payload.surface, "unified");
  assert.equal("remote" in payload, false);
  assert.deepEqual(htmlSinks, []);
});

test("mcp_templates: generates configs for Antigravity, Claude Code, Codex CLI, and Cursor", async () => {
  const { MCP_CLIENTS, generateMcpConfig } = await importWebModule("mcp_templates.js");
  assert.deepEqual(
    MCP_CLIENTS.map((c) => c.id),
    ["antigravity", "claude", "codex", "cursor"],
  );

  const opts = {
    url: "https://reach.example.com/mcp",
    token: "tok_secret_123",
    mode: "remote",
    surface: "unified",
  };

  const ag = JSON.parse(generateMcpConfig("antigravity", opts).content);
  assert.equal(ag.mcpServers.reach.serverUrl, opts.url);
  assert.equal(ag.mcpServers.reach.headers.Authorization, "Bearer tok_secret_123");
  assert.equal(ag.mcpServers.reach.headers["X-Reach-Mode"], "remote");
  assert.equal(ag.mcpServers.reach.headers["X-Reach-Surface"], "unified");

  const claude = JSON.parse(generateMcpConfig("claude", opts).content);
  assert.equal(claude.mcpServers.reach.type, "http");
  assert.equal(claude.mcpServers.reach.url, opts.url);

  const cursor = JSON.parse(generateMcpConfig("cursor", opts).content);
  assert.equal(cursor.mcpServers.reach.type, "streamable-http");
  assert.equal(cursor.mcpServers.reach.url, opts.url);

  const codex = generateMcpConfig("codex", { url: opts.url });
  assert.equal(codex.format, "toml");
  assert.ok(codex.content.includes("[mcp_servers.reach]"));
  assert.ok(codex.content.includes("<YOUR_TOKEN>"));
});

test("settings & connect CRUD: config core+advanced serialization and endpoint upsert/remove", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { serializeConfigForm } = await importWebModule("tab_settings.js");
  const { defaultEndpointTemplate, upsertEndpointInConfig, removeEndpointFromConfig } =
    await importWebModule("connect_editor.js");

  const cfg = serializeConfigForm({
    listen: "127.0.0.1:42373",
    admin_listen: "127.0.0.1:42374",
    default_cwd: "/work",
    shell: "bash",
    mode: "remote",
    tool_surface: "unified",
    host_label: "workstation",
    allowed_hosts: "mcp.example.com\n10.0.0.5",
    protected_paths: "/etc\n/root",
    requests_per_minute: "900",
    default_max_output_tokens: "4000",
    terminal_idle_s: "600",
    max_processes: "128",
    max_memory_mb: "2048",
    durability: "strict",
    protect_sensitive_paths: true,
  });
  assert.equal(cfg.mode, "remote");
  assert.equal(cfg.tool_surface, "unified");
  assert.deepEqual(cfg.allowed_hosts, ["mcp.example.com", "10.0.0.5"]);
  assert.equal(cfg.advanced.requests_per_minute, 900);
  assert.equal(cfg.advanced.max_memory_mb, 2048);
  assert.equal(cfg.advanced.durability, "strict");
  assert.equal(cfg.advanced.protect_sensitive_paths, true);

  let connectCfg = { target: "127.0.0.1:42373", endpoints: [] };
  for (const kind of ["ssh", "tls", "relay", "proxy"]) {
    connectCfg = upsertEndpointInConfig(connectCfg, -1, defaultEndpointTemplate(kind));
  }
  assert.equal(connectCfg.endpoints.length, 4);
  assert.deepEqual(
    connectCfg.endpoints.map((e) => e.kind),
    ["ssh", "tls", "relay", "proxy"],
  );
  connectCfg = removeEndpointFromConfig(connectCfg, 1);
  assert.equal(connectCfg.endpoints.length, 3);
  assert.deepEqual(htmlSinks, []);
});

test("tabs, runtime log viewer, and all 7 v3.2/v3.3 telemetry metrics render without HTML sinks", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;
  globalThis.location = { hash: "#overview" };

  const { store } = await importWebModule("state.js");
  const { selectTab } = await importWebModule("app.js");
  const { renderRuntimeTab } = await importWebModule("tab_runtime.js");
  const { renderSettingsTab } = await importWebModule("tab_settings.js");
  const { renderConnectTab } = await importWebModule("tab_connect.js");

  store.state = {
    version: "4.0.0",
    os: "linux",
    shell: "bash",
    home_dir: "/home/u/.config/reach",
    listen: "127.0.0.1:42373",
    admin_listen: "127.0.0.1:42374",
    local_mcp: "http://127.0.0.1:42373/mcp",
    connect_binary_available: true,
    clients: [],
    tasks: [{ id: "t1", kind: "shell", owner: "agent", state: "running" }],
    terminals: [{ id: "p_1", program: "bash", owner: "agent", pty: true, state: "running", pid: 42 }],
    connect: {
      pid: 99,
      stale: false,
      age_secs: 2,
      target: "127.0.0.1:42373",
      endpoints: [{ name: "primary-ssh", kind: "ssh", state: "connected", reconnects: 1 }],
    },
  };
  store.logs = { target: "audit", lines: 200, q: "config", entries: ['{"action":"config.update"}'] };
  store.metrics = {
    uptime_ms: 12000,
    overall_success_rate: 0.98,
    avg_ops_per_cell: 2.5,
    occ_hit_rate: 0.8,
    outer_tools: { Exec: { calls: 10, errors: 0, total_duration_ms: 500, max_duration_ms: 120 } },
    inner_ops: { read: { calls: 20, errors: 1, total_duration_ms: 400, max_duration_ms: 90 } },
    code_mode: { cells_total: 4, cells_completed: 4, inner_ops_total: 10 },
    ergonomics: {
      alias_rewrites: 2,
      bound_clamps: 1,
      occ_cache_hits: 8,
      occ_cache_misses: 2,
      shell_hints_emitted: 3,
      sandbox_tips_emitted: 1,
      dedent_edit_hits: 4,
      edit_not_found_count: 1,
      media_audio_emits: 7,
      transfer_downloads: 11,
      shell_compact_bytes_saved: 4096,
      proc_cursor_gap_events: 5,
      progress_notifications_sent: 17,
      policy_hook_denials: 3,
    },
    recent_friction: [],
  };
  store.configData = {
    home_dir: "/home/u/.config/reach",
    detected_shells: ["bash"],
    config: { listen: "127.0.0.1:42373", default_cwd: "/work", shell: "auto", mode: "code", tool_surface: "split", advanced: {} },
  };
  store.connectData = { binary_available: true, config_exists: true, config: { target: "127.0.0.1:42373", endpoints: [] }, status: store.state.connect };

  // Tab switching
  selectTab("runtime", { updateHash: false });
  assert.equal(byId.get("panel-runtime").hidden, false);
  assert.equal(byId.get("panel-overview").hidden, true);

  renderRuntimeTab({});
  const runtimeText = collectText(byId.get("panel-runtime"));
  assert.ok(runtimeText.includes("p_1"));
  assert.ok(runtimeText.includes("config.update"));

  renderConnectTab({});
  const connectText = collectText(byId.get("panel-connect"));
  assert.ok(connectText.includes("primary-ssh"));
  assert.ok(connectText.includes("connected"));

  // Verify ALL 7 previously missing v3.2/v3.3 telemetry fields are rendered in unified Runtime & Observatory tab!
  assert.ok(runtimeText.includes("音频输出 7"), "media_audio_emits missing");
  assert.ok(runtimeText.includes("流式下载 11"), "transfer_downloads missing");
  assert.ok(runtimeText.includes("4.0 KiB"), "shell_compact_bytes_saved missing");
  assert.ok(runtimeText.includes("Proc 游标缺口 5"), "proc_cursor_gap_events missing");
  assert.ok(runtimeText.includes("进度通知 17"), "progress_notifications_sent missing");
  assert.ok(runtimeText.includes("策略 Hook 拦截 3"), "policy_hook_denials missing");
  assert.ok(byId.get("metrics-reset-btn"), "Reset Metrics button missing");
  renderSettingsTab({});

  // v0.5 M0 Friction Radar: per-agent efficiency table + Top 10 friction leaderboards + Micro-Delta candidates
  store.metrics.raw_output_bytes_total = 20480;
  store.metrics.output_bytes_total = 5120;
  store.metrics.compression_savings_ratio = 0.75;
  store.metrics.by_agent = {
    claude_code: {
      cells_total: 4,
      cells_completed: 4,
      cells_failed: 0,
      inner_ops_total: 14,
      inner_op_errors: 0,
      dialect_hits: 0,
      alias_rewrites: 6,
      unknown_fields: 1,
      raw_output_bytes_total: 16384,
      output_bytes_total: 4096,
      avg_ops_per_cell: 3.5,
      success_rate: 1.0,
      compression_savings_ratio: 0.75,
    },
  };
  store.metrics.top_alias_rewrites = [
    { agent: "claude_code", op: "Read", field: "file_path", count: 6 },
  ];
  store.metrics.top_unknown_fields = [
    { agent: "claude_code", op: "Shell", field: "dangerouslyDisableSandbox", count: 2 },
  ];
  store.metrics.micro_delta_candidates = [
    { agent: "claude_code", op: "Read", field: "file_path", count: 6 },
  ];
  renderRuntimeTab({});
  const radarText = collectText(byId.get("panel-runtime"));
  assert.ok(radarText.includes("Claude Code"), "per-agent Claude Code label missing");
  assert.ok(radarText.includes("3.50"), "per-agent avg_ops_per_cell missing");
  assert.ok(radarText.includes("file_path"), "top alias rewrite field missing");
  assert.ok(radarText.includes("dangerouslyDisableSandbox"), "top unknown field missing");
  assert.ok(byId.get("metrics-micro-delta-candidates"), "Micro-Delta candidates card missing");

  assert.deepEqual(htmlSinks, []);
});

test("poll preservation: 5s polls update telemetry/status without clobbering form drafts, accordions, keygen, or log scroll", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { store } = await importWebModule("state.js");
  const { renderSettingsTab } = await importWebModule("tab_settings.js");
  const { renderConnectTab } = await importWebModule("tab_connect.js");
  const { renderRuntimeTab } = await importWebModule("tab_runtime.js");

  store.state = {
    listen: "127.0.0.1:42373",
    connect_binary_available: true,
    active_tasks: 1,
    active_terminals: 1,
    tasks: [{ id: "t1", kind: "shell", owner: "a", state: "running" }],
    terminals: [{ id: "p_1", program: "bash", owner: "a", pty: true, state: "running", pid: 10 }],
    connect: { endpoints: [{ name: "ep1", kind: "ssh", state: "connecting", reconnects: 0 }] },
  };
  store.configData = { home_dir: "/tmp/h", detected_shells: ["bash"], config: { listen: "127.0.0.1:42373", default_cwd: "/work", advanced: {} } };
  store.connectData = { binary_available: true, config: { target: "127.0.0.1:42373", endpoints: [] }, status: store.state.connect };
  store.logs = { target: "core", lines: 200, q: "warn", entries: ["line1", "line2"] };

  // Tab 5: settings form draft + accordion preserved on poll
  renderSettingsTab({});
  const listenInput = byId.get("cfg-listen");
  const accordion = byId.get("cfg-advanced-accordion");
  listenInput.value = "127.0.0.1:49999";
  accordion.open = true;
  renderSettingsTab({}, { fromPoll: true });
  assert.equal(byId.get("cfg-listen"), listenInput);
  assert.equal(byId.get("cfg-listen").value, "127.0.0.1:49999");
  assert.equal(byId.get("cfg-advanced-accordion").open, true);

  // Tab 3: connect status updates in place without clobbering keygen inputs
  renderConnectTab({});
  const keygenName = byId.get("keygen-name");
  keygenName.value = "my-node-draft";
  store.state.connect = { endpoints: [{ name: "ep1", kind: "ssh", state: "connected", reconnects: 2 }] };
  renderConnectTab({}, { fromPoll: true });
  assert.equal(byId.get("keygen-name"), keygenName);
  assert.equal(byId.get("keygen-name").value, "my-node-draft");
  assert.ok(collectText(byId.get("connect-status-table-wrap")).includes("connected"));

  // Tab 4: runtime tables update in place without clobbering log filter/scrollTop
  renderRuntimeTab({});
  const filterInput = byId.get("log-filter-input");
  const viewport = byId.get("log-viewport");
  filterInput.value = "custom-filter";
  viewport.scrollTop = 95;
  store.state.active_tasks = 2;
  renderRuntimeTab({}, { fromPoll: true });
  assert.equal(byId.get("log-filter-input"), filterInput);
  assert.equal(byId.get("log-filter-input").value, "custom-filter");
  assert.equal(byId.get("log-viewport").scrollTop, 95);
  assert.equal(byId.get("runtime-tasks-pill").textContent, "活跃 2");

  assert.deepEqual(htmlSinks, []);
});

test("schema & escaping regressions: proxy omits target, TOML escapes serverName, 0 preserved, null denied_paths safe", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;
  // Pre-register policy dialog inputs
  for (const id of ["policy-cred-id", "policy-path-mode", "policy-paths", "policy-paths-wrap", "policy-default-cwd", "policy-mode", "policy-surface"]) {
    document.createElement("input").setAttribute("id", id);
  }

  const { generateMcpConfig } = await importWebModule("mcp_templates.js");
  const { serializeConfigForm } = await importWebModule("tab_settings.js");
  const { openPolicyDialog } = await importWebModule("tab_credentials.js");
  const { openEndpointModal } = await importWebModule("connect_editor.js");

  // Codex TOML escaping
  const codex = generateMcpConfig("codex", { url: "http://127.0.0.1:42373/mcp", serverName: 'my.reach]\n[injected' });
  const headerLine = codex.content.split("\n")[0];
  assert.equal(headerLine, '[mcp_servers."my.reach]\\n[injected"]');

  // Numeric 0 preserved in serializeConfigForm
  const cfgZero = serializeConfigForm({ requests_per_minute: 0, default_max_output_tokens: 0, terminal_idle_s: 0, max_processes: 0 });
  assert.equal(cfgZero.advanced.requests_per_minute, 0);
  assert.equal(cfgZero.advanced.default_max_output_tokens, 0);
  assert.equal(cfgZero.advanced.terminal_idle_s, 0);
  assert.equal(cfgZero.advanced.max_processes, 0);

  // openPolicyDialog handles null denied_paths without throwing
  openPolicyDialog({ id: "cred-1", path_mode: "deny", denied_paths: null });
  assert.equal(byId.get("policy-paths").value, "");

  // proxy & gateway endpoint modals must never emit forbidden target field, and gateway preserves peers[] deep-cloned
  let savedEp = null;
  openEndpointModal(
    -1,
    { kind: "proxy", name: "p1", listen: "127.0.0.1:42375", relay_host: "r.example.com", relay_port: 443, sni: "n1.internal", pinned_spki_sha256: "abc", target: "127.0.0.1:42373" },
    (_i, ep) => { savedEp = ep; },
  );
  byId.get("endpoint-form").onsubmit({ preventDefault() {} });
  assert.equal("target" in savedEp, false);

  const origPeers = [{ name: "laptop", policy: "read_only", routes: [{ kind: "local", target: "127.0.0.1:42373" }] }];
  let savedGw = null;
  openEndpointModal(
    0,
    { kind: "gateway", name: "gw1", listen: "127.0.0.1:42400", default_peer: "laptop", auth_token_file: "keys/gw.tok", peers: origPeers, target: "127.0.0.1:42373" },
    (_i, ep) => { savedGw = ep; },
  );
  byId.get("endpoint-form").onsubmit({ preventDefault() {} });
  assert.equal(savedGw.kind, "gateway");
  assert.equal("target" in savedGw, false, "gateway must strip target");
  assert.deepEqual(savedGw.peers, origPeers, "gateway peers[] must be preserved intact");
  assert.notEqual(savedGw.peers, origPeers, "gateway peers[] must be deep-cloned");

  // Switching an existing gateway draft to another kind must strip gateway-only fields
  let savedSwitched = null;
  openEndpointModal(
    0,
    { kind: "gateway", name: "gw1", listen: "127.0.0.1:42400", default_peer: "laptop", auth_token_file: "keys/gw.tok", peers: origPeers },
    (_i, ep) => { savedSwitched = ep; },
  );
  byId.get("endpoint-field-kind").change("ssh");
  byId.get("endpoint-form").onsubmit({ preventDefault() {} });
  assert.equal(savedSwitched.kind, "ssh");
  assert.equal("peers" in savedSwitched, false, "non-gateway kind must omit peers");
  assert.equal("default_peer" in savedSwitched, false, "non-gateway kind must omit default_peer");
  assert.equal("auth_token_file" in savedSwitched, false, "non-gateway kind must omit auth_token_file");
  assert.deepEqual(htmlSinks, []);
});

test("authEpoch & Core restart UX: stale poll ignored after logout and Core restart locks cleanly", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId } = createFakeDom();
  globalThis.document = document;

  const { store } = await importWebModule("state.js");
  const { logoutSession } = await importWebModule("api.js");
  const { loadState, handleCoreRestart } = await importWebModule("app.js");

  // Stale loadState resolving after logout must not reopen workspace
  store.session = "sess-1";
  byId.get("locked").hidden = false;
  byId.get("workspace").hidden = true;
  let resolveFetch;
  const pendingState = loadState({
    fromPoll: true,
    fetchFn: () => new Promise((r) => { resolveFetch = r; }),
  });
  await logoutSession(async () => ({ ok: true, json: async () => ({}) }));
  resolveFetch({ ok: true, json: async () => ({ version: "4.0.0" }) });
  await pendingState;
  assert.equal(byId.get("workspace").hidden, true);
  assert.equal(byId.get("locked").hidden, false);

  // handleCoreRestart locks cleanly after /health returns 200 without spamming config errors
  store.session = "sess-2";
  store.csrf = "csrf-2";
  await handleCoreRestart({
    maxAttempts: 2,
    delayMs: 1,
    fetchFn: async (url) => {
      if (url === "/api/service/restart") return { ok: true, json: async () => ({ status: "restarting" }) };
      if (url === "/health") return { ok: true, json: async () => ({ status: "ok" }) };
      throw new Error(`unexpected fetch ${url}`);
    },
  });
  assert.equal(store.session, "");
  assert.equal(byId.get("locked").hidden, false);
  assert.ok(byId.get("login-message").textContent.includes("reach ui"));
});

test("v4.1 UI upgrades: topology map, SVG gauges/charts, structured audit & level logs, confirm dialog, and first-click theme toggle", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;
  globalThis.matchMedia = () => ({ matches: true });

  const { initTheme, toggleTheme, getEffectiveTheme, store } = await importWebModule("state.js");
  const { confirmAction } = await importWebModule("dom.js");
  const { renderOverviewTab } = await importWebModule("tab_overview.js");
  const { renderRuntimeTab } = await importWebModule("tab_runtime.js");
  const { buildMetricsSection } = await importWebModule("metrics.js");

  // First-click theme toggle flips away from OS dark preference
  initTheme(document, { getItem: () => null });
  assert.equal(getEffectiveTheme(document), "dark");
  const flipped = toggleTheme(document, { setItem() {} });
  assert.equal(flipped, "light");

  // Overview topology renders live endpoints and core metadata (including object-shaped terminal_backend)
  store.state = {
    version: "4.0.0",
    os: "windows",
    shell: "pwsh",
    host_label: "Windows-PC",
    terminal_backend: { implementation: "microsoft_redistributable_conpty", available: true },
    listen: "127.0.0.1:42373",
    admin_listen: "127.0.0.1:42374",
    local_mcp: "http://127.0.0.1:42373/mcp",
    connect_binary_available: true,
    clients: [{ id: "c1", label: "Claude", revoked: false, scopes: ["*"] }],
    connect: { pid: 123, stale: false, target: "127.0.0.1:42373", endpoints: [{ name: "tokyo", kind: "ssh", state: "connected" }] },
  };
  let jumpedTab = null;
  renderOverviewTab({ onSelectTab: (t) => { jumpedTab = t; } });
  const ovText = collectText(byId.get("panel-overview"));
  assert.ok(ovText.includes("实时链路拓扑"));
  assert.ok(ovText.includes("tokyo (ssh)"));
  assert.ok(ovText.includes("Windows-PC"));
  assert.ok(ovText.includes("microsoft_redistributable_conpty"));
  assert.equal(ovText.includes("[object Object]"), false);
  assert.equal(jumpedTab, null);

  // Metrics renders SVG gauges + Top Tools bar chart
  const metricsNode = buildMetricsSection({
    uptime_ms: 5000,
    overall_success_rate: 0.96,
    occ_hit_rate: 0.75,
    avg_ops_per_cell: 3,
    outer_tools: { Exec: { calls: 12, errors: 0, total_duration_ms: 600, max_duration_ms: 90 } },
    inner_ops: { read: { calls: 24, errors: 1, total_duration_ms: 240, max_duration_ms: 40 } },
    code_mode: { cells_total: 4, cells_completed: 3, cells_yielded: 1, inner_ops_total: 12 },
    ergonomics: { occ_cache_hits: 3, occ_cache_misses: 1 },
  });
  const mText = collectText(metricsNode);
  assert.ok(mText.includes("整体调用成功率"));
  assert.ok(mText.includes("Top 工具与原语分布"));
  assert.ok(mText.includes("96.0%"));

  // Structured Audit view & level filter
  store.logs = {
    target: "audit",
    lines: 100,
    q: "",
    level: "all",
    autoFollow: false,
    structuredAudit: true,
    entries: ['{"ts":"2026-12-25T15:00:00Z","action":"token.issue","principal":"claude","ok":true}'],
  };
  renderRuntimeTab({});
  const auditText = collectText(byId.get("panel-runtime"));
  assert.ok(auditText.includes("token.issue"));
  assert.ok(auditText.includes("claude"));

  // Custom confirmAction resolves true on confirm click and false on cancel
  const pOk = confirmAction({ title: "T", message: "M", confirmLabel: "Go", danger: true });
  assert.equal(byId.get("confirm-dialog").open, true);
  byId.get("confirm-ok-btn").onclick();
  assert.equal(await pOk, true);

  const pCancel = confirmAction({ title: "T2", message: "M2" });
  byId.get("confirm-cancel-btn").onclick();
  assert.equal(await pCancel, false);

  assert.deepEqual(htmlSinks, []);
});

test("connect_editor: single-string and multi-pin array SPKI round-trip without clobbering or HTML sinks", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { formatSpkiPins, parseSpkiPins, openEndpointModal } = await importWebModule("connect_editor.js");

  assert.equal(formatSpkiPins("pin-a"), "pin-a");
  assert.equal(formatSpkiPins(["pin-a", " pin-b "]), "pin-a, pin-b");
  assert.equal(formatSpkiPins(""), "");
  assert.equal(formatSpkiPins(null), "");

  assert.equal(parseSpkiPins("pin-a"), "pin-a");
  assert.equal(parseSpkiPins(" pin-a , "), "pin-a");
  assert.deepEqual(parseSpkiPins("pin-a, pin-b"), ["pin-a", "pin-b"]);
  assert.deepEqual(parseSpkiPins(["pin-a", "pin-b"]), ["pin-a", "pin-b"]);
  assert.equal(parseSpkiPins(""), undefined);
  assert.equal(parseSpkiPins(" , "), undefined);

  const findInput = (node, name) => {
    if (!node || typeof node !== "object") return null;
    if (node.tagName === "INPUT" && node.getAttribute("name") === name) return node;
    for (const child of node.children || []) {
      const hit = findInput(child, name);
      if (hit) return hit;
    }
    return null;
  };

  // Multi-pin array displayed comma-separated and preserved on unmodified submit
  let savedRelay = null;
  openEndpointModal(
    0,
    {
      kind: "relay",
      name: "r1",
      relay_host: "relay.example.com",
      relay_port: 443,
      relay_spki_sha256: ["aaa111", "bbb222"],
      pinned_spki_sha256: "ccc333",
    },
    (_i, ep) => { savedRelay = ep; },
  );
  const relayForm = byId.get("endpoint-form");
  const relayPinInput = findInput(relayForm, "relay_spki_sha256");
  assert.ok(relayPinInput);
  assert.equal(relayPinInput.value, "aaa111, bbb222");
  relayForm.onsubmit({ preventDefault() {} });
  assert.deepEqual(savedRelay.relay_spki_sha256, ["aaa111", "bbb222"]);
  assert.equal(savedRelay.pinned_spki_sha256, "ccc333");

  // Single pin string edited to empty is omitted; proxy still omits target
  let savedProxy = null;
  openEndpointModal(
    -1,
    {
      kind: "proxy",
      name: "p1",
      listen: "127.0.0.1:42375",
      relay_host: "relay.example.com",
      relay_port: 443,
      sni: "n1.internal",
      pinned_spki_sha256: "",
      target: "127.0.0.1:42373",
    },
    (_i, ep) => { savedProxy = ep; },
  );
  byId.get("endpoint-form").onsubmit({ preventDefault() {} });
  assert.equal("pinned_spki_sha256" in savedProxy, false);
  assert.equal("target" in savedProxy, false);
  assert.deepEqual(htmlSinks, []);
});

test("v0.4.2 buildIssuePayload includes optional max_output_tokens when provided", async () => {
  const { buildIssuePayload } = await importWebModule("tab_credentials.js");
  const p1 = buildIssuePayload({ label: "agy", max_output_tokens: "2300" });
  assert.equal(p1.max_output_tokens, 2300);
  const p2 = buildIssuePayload({ label: "default", max_output_tokens: "" });
  assert.equal("max_output_tokens" in p2, false);
});

test("v0.4.4 runtime-rollback-last-btn syncs disabled state on poll and reads latest store.recentChanges dynamically", async () => {
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;
  globalThis.__REACH_TEST_MODE__ = true;
  const { store } = await importWebModule("state.js");
  const { renderRuntimeTab } = await importWebModule("tab_runtime.js");

  const findById = (node, id) => {
    if (!node || typeof node !== "object") return null;
    if (node.id === id) return node;
    for (const child of node.children || []) {
      const hit = findById(child, id);
      if (hit) return hit;
    }
    return null;
  };
  const registerTreeIds = (node) => {
    if (!node || typeof node !== "object") return;
    if (node.id) byId.set(node.id, node);
    for (const child of node.children || []) registerTreeIds(child);
  };

  store.state = { active_terminals: 0, active_tasks: 0, terminals: [], tasks: [] };
  store.recentChanges = [];
  let rollbackPayload = null;
  const actions = { onRollbackChanges: (p) => { rollbackPayload = p; } };

  // Initial render with empty recentChanges disables the button
  renderRuntimeTab(actions, { fromPoll: false });
  registerTreeIds(byId.get("panel-runtime"));
  const btn = byId.get("runtime-rollback-last-btn") || findById(byId.get("panel-runtime"), "runtime-rollback-last-btn");
  assert.ok(btn, "expected #runtime-rollback-last-btn");
  assert.equal(btn.disabled, true);

  // Poll update with new group enables the button and updates pill without full re-render
  store.recentChanges = [{ group_id: "cell_first", owner: "alice", tools: ["edit"], files: ["a.rs"], task_count: 1 }];
  renderRuntimeTab(actions, { fromPoll: true });
  assert.equal(btn.disabled, false);
  assert.equal(byId.get("runtime-changes-pill").textContent, "1 组");

  // Mutate store.recentChanges again without full re-render; clicking must read the new latest entry dynamically
  store.recentChanges = [{ group_id: "cell_second", owner: "alice", tools: ["write"], files: ["b.rs", "c.rs"], task_count: 2 }];
  renderRuntimeTab(actions, { fromPoll: true });
  btn.click();
  assert.equal(byId.get("confirm-dialog").open, true);
  assert.ok(byId.get("confirm-dialog-title").textContent.includes("cell_second"));
  assert.ok(byId.get("confirm-dialog-message").textContent.includes("2"));
  byId.get("confirm-ok-btn").onclick();
  await Promise.resolve();
  assert.deepEqual(rollbackPayload, { last: true });

  // Poll update back to empty disables the button again
  store.recentChanges = [];
  renderRuntimeTab(actions, { fromPoll: true });
  assert.equal(btn.disabled, true);
  assert.deepEqual(htmlSinks, []);
});

test("v0.4.4 rollbackInFlight disables rollback-last and row rollback buttons until cleared", async () => {
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;
  globalThis.__REACH_TEST_MODE__ = true;
  const { store } = await importWebModule("state.js");
  const { renderRuntimeTab } = await importWebModule("tab_runtime.js");

  const collectButtons = (node, acc = []) => {
    if (!node || typeof node !== "object") return acc;
    if (node.tagName === "BUTTON") acc.push(node);
    for (const child of node.children || []) collectButtons(child, acc);
    return acc;
  };
  const registerTreeIds = (node) => {
    if (!node || typeof node !== "object") return;
    if (node.id) byId.set(node.id, node);
    for (const child of node.children || []) registerTreeIds(child);
  };

  store.state = { active_terminals: 0, active_tasks: 0, terminals: [], tasks: [] };
  store.recentChanges = [{ group_id: "cell_abc", owner: "alice", tools: ["edit"], files: ["a.rs"], task_count: 1 }];
  store.rollbackInFlight = true;
  renderRuntimeTab({}, { fromPoll: false });
  registerTreeIds(byId.get("panel-runtime"));
  assert.equal(byId.get("runtime-rollback-last-btn").disabled, true);
  const rowBtnsInFlight = collectButtons(byId.get("runtime-changes-wrap"));
  assert.equal(rowBtnsInFlight.length, 1);
  assert.equal(rowBtnsInFlight[0].disabled, true);

  store.rollbackInFlight = false;
  renderRuntimeTab({}, { fromPoll: true });
  assert.equal(byId.get("runtime-rollback-last-btn").disabled, false);
  const rowBtnsReady = collectButtons(byId.get("runtime-changes-wrap"));
  assert.equal(rowBtnsReady.length, 1);
  assert.equal(rowBtnsReady[0].disabled, false);
  assert.deepEqual(htmlSinks, []);
});

test("v0.4.4 logoutSession clears recentChanges and rollbackInFlight even when /api/logout rejects", async () => {
  const { store } = await importWebModule("state.js");
  const { logoutSession } = await importWebModule("api.js");
  store.session = "sess-1";
  store.csrf = "csrf-1";
  store.state = { active_tasks: 1 };
  store.recentChanges = [{ group_id: "cell_stale", owner: "alice", tools: ["edit"], files: ["a.rs"], task_count: 1 }];
  store.rollbackInFlight = true;
  const prevEpoch = store.authEpoch;

  await assert.rejects(() => logoutSession(async () => { throw new Error("network down"); }), /network down/);
  assert.equal(store.authEpoch, prevEpoch + 1);
  assert.equal(store.session, "");
  assert.equal(store.csrf, "");
  assert.equal(store.state, null);
  assert.deepEqual(store.recentChanges, []);
  assert.equal(store.rollbackInFlight, false);
});

test("connect_editor P1-15 & P1-16: maps legacy alpn to tls-alpn select and keeps dialog open on save failure", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { openEndpointModal } = await importWebModule("connect_editor.js");

  const findByTagAndName = (node, tag, name) => {
    if (!node || typeof node !== "object") return null;
    if (node.tagName === tag && node.getAttribute("name") === name) return node;
    for (const child of node.children || []) {
      const hit = findByTagAndName(child, tag, name);
      if (hit) return hit;
    }
    return null;
  };
  const findSubmit = (node) => {
    if (!node || typeof node !== "object") return null;
    if (node.tagName === "BUTTON" && node.getAttribute("type") === "submit") return node;
    for (const child of node.children || []) {
      const hit = findSubmit(child);
      if (hit) return hit;
    }
    return null;
  };

  let savedEp = null;
  openEndpointModal(
    0,
    { kind: "relay", name: "r-alpn", relay_host: "relay.example.com", relay_port: 443, transport: "alpn" },
    async (_i, ep) => { savedEp = ep; return false; },
  );
  const form = byId.get("endpoint-form");
  const dialog = byId.get("endpoint-dialog");
  const select = findByTagAndName(form, "SELECT", "transport");
  const submitBtn = findSubmit(form);
  assert.ok(select, "expected transport <select>");
  assert.equal(select.value, "tls-alpn");
  assert.deepEqual(select.children.map((o) => o.value), ["wss", "tls-alpn"]);

  // Failure (return false) keeps dialog open and re-enables submit button
  await form.onsubmit({ preventDefault() {} });
  assert.equal(savedEp.transport, "tls-alpn");
  assert.equal(dialog.open, true);
  assert.equal(submitBtn.disabled, false);

  // Success (return true) closes dialog
  let closeResolve;
  openEndpointModal(
    0,
    { kind: "relay", name: "r-ok", relay_host: "relay.example.com", relay_port: 443, transport: "wss" },
    () => new Promise((r) => { closeResolve = r; }),
  );
  const form2 = byId.get("endpoint-form");
  const submitBtn2 = findSubmit(form2);
  const p = form2.onsubmit({ preventDefault() {} });
  assert.equal(submitBtn2.disabled, true);
  closeResolve(true);
  await p;
  assert.equal(dialog.open, false);
  assert.equal(submitBtn2.disabled, false);
  assert.deepEqual(htmlSinks, []);
});

test("self-upgrade UI: settings upgrade card renders status/rollback, preserves version draft across polls, and API waits for /health", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { store } = await importWebModule("state.js");
  const { triggerCoreUpgradeAndWait, triggerCoreRollbackAndWait } = await importWebModule("api.js");
  const { renderSettingsTab } = await importWebModule("tab_settings.js");

  store.session = "a".repeat(64);
  store.csrf = "b".repeat(64);
  store.state = {
    version: "0.4.6",
    boot_id: "boot-old-1",
    upgrade_active: false,
    upgrade_status: { operation: "upgrade", phase: "succeeded", to_version: "v0.4.6", core_only: true },
    rollback_available: true,
    rollback_slot: { from_version: "0.4.5", to_version: "v0.4.6", core_only: true, file_count: 2 },
  };
  store.configData = { home_dir: "/tmp/h", detected_shells: ["bash"], config: { listen: "127.0.0.1:42373", default_cwd: "/work", advanced: {} } };

  renderSettingsTab({});
  const verInput = byId.get("upgrade-version-input");
  const coreOnly = byId.get("upgrade-core-only");
  assert.ok(verInput, "upgrade version input missing");
  assert.equal(coreOnly.checked, true);
  assert.ok(byId.get("upgrade-rollback-btn"), "rollback button missing when slot available");

  verInput.value = "v0.4.7";
  store.state.upgrade_status = { operation: "upgrade", phase: "rolled_back", to_version: "v0.4.7", core_only: true, error: "health probe timeout" };
  renderSettingsTab({}, { fromPoll: true });
  assert.equal(byId.get("upgrade-version-input"), verInput);
  assert.equal(byId.get("upgrade-version-input").value, "v0.4.7");
  const statusText = byId.get("settings-upgrade-status-wrap").textContent;
  assert.ok(statusText.includes("rolled_back"));
  assert.ok(statusText.includes("health probe timeout"));

  // API upgrade helper ignores old boot_id responses until the new Core process boots.
  const calls = [];
  let healthTry = 0;
  const mockFetch = async (url, init) => {
    calls.push({ url, method: init?.method || "GET", body: init?.body ? JSON.parse(init.body) : null });
    if (url === "/api/service/upgrade") {
      return { ok: true, status: 202, json: async () => ({ ok: true, upgrading: true, to_version: "v0.4.7" }) };
    }
    if (url === "/api/service/rollback") {
      return { ok: true, status: 202, json: async () => ({ ok: true, rolling_back: true }) };
    }
    if (url === "/health") {
      healthTry += 1;
      // First poll still hits old Core before shutdown (same boot_id -> must keep waiting!)
      if (healthTry === 1) return { ok: true, status: 200, json: async () => ({ ok: true, version: "0.4.6", boot_id: "boot-old-1" }) };
      if (healthTry === 2) throw new Error("ECONNREFUSED");
      return { ok: true, status: 200, json: async () => ({ ok: true, version: "0.4.7", boot_id: "boot-new-2" }) };
    }
    throw new Error(`unexpected ${url}`);
  };
  const upRes = await triggerCoreUpgradeAndWait({ version: "v0.4.7", core_only: true }, { maxAttempts: 6, delayMs: 5 }, mockFetch);
  assert.equal(store.upgrading, false);
  assert.equal(healthTry, 3, "must not return early on pre-swap boot_id");
  assert.equal(upRes.health.version, "0.4.7");
  assert.equal(upRes.likelyRolledBack, false);
  assert.equal(calls[0].url, "/api/service/upgrade");
  assert.deepEqual(calls[0].body, { version: "v0.4.7", core_only: true });

  // Detect auto-rollback when new boot_id still reports the previous version.
  const rbMockFetch = async (url) => {
    if (url === "/api/service/upgrade") {
      return { ok: true, status: 202, json: async () => ({ ok: true, upgrading: true, to_version: "v0.4.7" }) };
    }
    if (url === "/health") {
      return { ok: true, status: 200, json: async () => ({ ok: true, version: "0.4.6", boot_id: "boot-rolled-back-3" }) };
    }
    throw new Error(`unexpected ${url}`);
  };
  const autoRbRes = await triggerCoreUpgradeAndWait({ version: "v0.4.7", core_only: true }, { maxAttempts: 3, delayMs: 5 }, rbMockFetch);
  assert.equal(autoRbRes.likelyRolledBack, true);
  assert.equal(autoRbRes.nextVersion, "0.4.6");

  // Explicit rollback accepts legacy binary without boot_id.
  const legacyFetch = async (url) => {
    if (url === "/api/service/rollback") {
      return { ok: true, status: 202, json: async () => ({ ok: true, rolling_back: true }) };
    }
    if (url === "/health") {
      return { ok: true, status: 200, json: async () => ({ ok: true, version: "0.4.5" }) };
    }
    throw new Error(`unexpected ${url}`);
  };
  const rbRes = await triggerCoreRollbackAndWait({ core_only: true }, { maxAttempts: 3, delayMs: 5 }, legacyFetch);
  assert.equal(store.upgrading, false);
  assert.equal(rbRes.accepted.rolling_back, true);
  assert.equal(rbRes.nextVersion, "0.4.5");
  assert.deepEqual(htmlSinks, []);
});

test("ui-dev security & platform helpers: Host allowlist, Sec-Fetch-Site guard, Origin rewrite, and cross-platform --open", async () => {
  const {
    DEV_PORT,
    UPSTREAM_ORIGIN,
    buildBrowserOpenCommand,
    isAllowedDevHost,
    isSameOriginBrowserRequest,
    rewriteProxyHeaders,
  } = await import("./ui-dev.mjs");

  assert.equal(isAllowedDevHost(`127.0.0.1:${DEV_PORT}`), true);
  assert.equal(isAllowedDevHost(`LOCALHOST:${DEV_PORT}`), true);
  assert.equal(isAllowedDevHost(`[::1]:${DEV_PORT}`), true);
  assert.equal(isAllowedDevHost(`attacker.example:${DEV_PORT}`), false);
  assert.equal(isAllowedDevHost("127.0.0.1:9999"), false);
  assert.equal(isAllowedDevHost(""), false);

  assert.equal(isSameOriginBrowserRequest({}), true);
  assert.equal(isSameOriginBrowserRequest({ "sec-fetch-site": "none" }), true);
  assert.equal(isSameOriginBrowserRequest({ "sec-fetch-site": "same-origin", origin: `http://127.0.0.1:${DEV_PORT}` }), true);
  assert.equal(isSameOriginBrowserRequest({ "sec-fetch-site": "cross-site" }), false);
  assert.equal(isSameOriginBrowserRequest({ "sec-fetch-site": "same-site" }), false);
  assert.equal(isSameOriginBrowserRequest({ origin: `http://evil.test:${DEV_PORT}` }), false);

  // Trusted dev Origin/Referer are mapped to UPSTREAM_ORIGIN; untrusted Origin is preserved so backend rejects it.
  const trusted = rewriteProxyHeaders({
    host: `localhost:${DEV_PORT}`,
    origin: `http://localhost:${DEV_PORT}`,
    referer: `http://localhost:${DEV_PORT}/#connect`,
  });
  assert.equal(trusted.host, UPSTREAM_ORIGIN.replace("http://", ""));
  assert.equal(trusted.origin, UPSTREAM_ORIGIN);
  assert.equal(trusted.referer, `${UPSTREAM_ORIGIN}/#connect`);

  const untrusted = rewriteProxyHeaders({
    host: `127.0.0.1:${DEV_PORT}`,
    origin: `http://evil.test:${DEV_PORT}`,
  });
  assert.equal(untrusted.origin, `http://evil.test:${DEV_PORT}`);

  assert.deepEqual(buildBrowserOpenCommand("http://127.0.0.1:46380/__login", "win32"), {
    cmd: "cmd.exe",
    args: ["/d", "/s", "/c", "start", "", "http://127.0.0.1:46380/__login"],
  });
  assert.deepEqual(buildBrowserOpenCommand("http://127.0.0.1:46380/__login", "darwin"), {
    cmd: "open",
    args: ["http://127.0.0.1:46380/__login"],
  });
  assert.deepEqual(buildBrowserOpenCommand("http://127.0.0.1:46380/__login", "linux"), {
    cmd: "xdg-open",
    args: ["http://127.0.0.1:46380/__login"],
  });
});

test("lock-screen locale toggle preserves and translates active session-expired/restart notices instead of wiping #login-message", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const msgNode = byId.get("login-message");
  msgNode.setAttribute("data-i18n", "登录链接有效 3 分钟，单次兑换后立即销毁。");
  msgNode.textContent = "登录链接有效 3 分钟，单次兑换后立即销毁。";

  const { setLocale } = await importWebModule("i18n.js");
  const { store } = await importWebModule("state.js");
  const { loadState, switchLocale } = await importWebModule("app.js");

  setLocale("zh");
  store.session = "a".repeat(64);
  store.csrf = "b".repeat(64);

  // Simulate 401 session expiry transitioning to locked screen with dynamic notice.
  await loadState({
    fetchFn: async () => ({
      ok: false,
      status: 401,
      headers: { get: () => "application/json" },
      json: async () => ({ error: "unauthorized" }),
    }),
  });
  assert.ok(msgNode.textContent.includes("登录已过期"), `got zh: ${msgNode.textContent}`);

  // Switching to English on the lock screen must translate the expiry notice rather than resetting to default static i18n!
  switchLocale("en");
  assert.ok(msgNode.textContent.includes("Session expired"), `got en: ${msgNode.textContent}`);
  switchLocale("zh");
  assert.ok(msgNode.textContent.includes("登录已过期"), `got zh back: ${msgNode.textContent}`);
  assert.deepEqual(htmlSinks, []);
});

test("i18n EN dictionary covers 100% of Chinese t(...) calls across web/js/*.js and data-i18n* attributes in web/index.html", async () => {
  const { EN } = await importWebModule("i18n.js");
  const missing = [];

  for (const file of listFiles(JS_DIR, ".js")) {
    const src = fs.readFileSync(path.join(JS_DIR, file), "utf8");
    const tRe = /\bt\(\s*"((?:\\.|[^"\\])*)"\s*(?:,\s*([^)]*?))?\)/g;
    let m;
    while ((m = tRe.exec(src)) !== null) {
      const key = JSON.parse(`"${m[1]}"`);
      const rest = (m[2] || "").trim();
      let depth = 0;
      let hasEnOverride = false;
      for (const ch of rest) {
        if (ch === "{" || ch === "[" || ch === "(") depth += 1;
        else if (ch === "}" || ch === "]" || ch === ")") depth -= 1;
        else if (ch === "," && depth === 0) {
          hasEnOverride = true;
          break;
        }
      }
      if (hasEnOverride || !/[\u4e00-\u9fff]/.test(key)) continue;
      if (!Object.prototype.hasOwnProperty.call(EN, key)) {
        missing.push(`${file}: ${key}`);
      }
    }
  }

  const indexHtml = fs.readFileSync(path.join(WEB_DIR, "index.html"), "utf8");
  const attrRe = /data-i18n(?:-[a-z-]+)?="([^"]+)"/g;
  let hm;
  while ((hm = attrRe.exec(indexHtml)) !== null) {
    const key = hm[1].replace(/&quot;/g, '"').replace(/&amp;/g, "&");
    if (/[\u4e00-\u9fff]/.test(key) && !Object.prototype.hasOwnProperty.call(EN, key)) {
      missing.push(`index.html: ${key}`);
    }
  }

  assert.deepEqual(missing, []);
});

test("connect_editor preserves per-kind drafts across gateway -> ssh -> gateway switches and constrains port inputs", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { openEndpointModal } = await importWebModule("connect_editor.js");
  const origPeers = [
    { name: "desk", policy: "read_only", routes: [{ kind: "local", target: "127.0.0.1:42373" }] },
  ];
  let saved = null;
  openEndpointModal(
    0,
    {
      kind: "gateway",
      name: "gw-main",
      listen: "127.0.0.1:42400",
      default_peer: "desk",
      auth_token_file: "keys/gw.tok",
      peers: origPeers,
    },
    (_idx, ep) => {
      saved = ep;
    },
  );

  // Switch away to ssh (verify port min/max bounds), rename endpoint, then switch back to gateway!
  byId.get("endpoint-field-kind").change("ssh");
  const portInput = byId.get("endpoint-field-remote_port");
  assert.ok(portInput);
  assert.equal(portInput.getAttribute("min"), "1");
  assert.equal(portInput.getAttribute("max"), "65535");
  byId.get("endpoint-field-name").input("gw-renamed");

  byId.get("endpoint-field-kind").change("gateway");
  await byId.get("endpoint-form").onsubmit({ preventDefault() {} });

  assert.equal(saved.kind, "gateway");
  assert.equal(saved.name, "gw-renamed");
  assert.equal(saved.listen, "127.0.0.1:42400");
  assert.equal(saved.default_peer, "desk");
  assert.equal(saved.auth_token_file, "keys/gw.tok");
  assert.deepEqual(saved.peers, origPeers);
  assert.deepEqual(htmlSinks, []);
});

test("tab_connect Keygen inputs & result survive switchLocale and reset on clearClientSession", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { setLocale } = await importWebModule("i18n.js");
  const { store, clearClientSession } = await importWebModule("state.js");
  const { switchLocale } = await importWebModule("app.js");
  const { renderConnectTab } = await importWebModule("tab_connect.js");

  setLocale("zh");
  store.session = "a".repeat(64);
  store.csrf = "b".repeat(64);
  store.activeTab = "connect";
  store.state = { listen: "127.0.0.1:42373", connect_binary_available: true, clients: [] };
  store.connectData = { binary_available: true, config_exists: true, config: { target: "127.0.0.1:42373", endpoints: [] } };

  renderConnectTab({
    onKeygen: async (body) => ({ kind: body.kind, name: body.name, spki_sha256: "deadbeef" }),
  });

  // Switch to self_signed, fill inputs, and submit keygen
  const panel = byId.get("panel-connect");
  const findSegBtn = (node, labelSubstr) => {
    if (!node || typeof node !== "object") return null;
    if (node.tagName === "BUTTON" && node.textContent.includes(labelSubstr)) return node;
    for (const c of node.children || []) {
      const hit = findSegBtn(c, labelSubstr);
      if (hit) return hit;
    }
    return null;
  };
  const x509Btn = findSegBtn(panel, "X.509");
  assert.ok(x509Btn);
  x509Btn.click();

  byId.get("keygen-name").input("edge-node");
  byId.get("keygen-san").input("edge-node.reach.internal");
  byId.get("keygen-days").input("730");
  byId.get("keygen-force").change(true);
  await byId.get("keygen-submit-btn").click();
  // Wait microtask for async click handler
  await new Promise((r) => setTimeout(r, 10));

  assert.equal(byId.get("keygen-result").hidden, false);
  assert.ok(byId.get("keygen-result").textContent.includes("已生成 self_signed (edge-node)"));

  // Switch locale to English: inputs and result box must remain intact and re-localized!
  switchLocale("en");
  assert.equal(byId.get("keygen-name").value, "edge-node");
  assert.equal(byId.get("keygen-san").value, "edge-node.reach.internal");
  assert.equal(byId.get("keygen-days").value, "730");
  assert.equal(byId.get("keygen-force").checked, true);
  assert.equal(byId.get("keygen-result").hidden, false);
  assert.ok(byId.get("keygen-result").textContent.includes("Generated self_signed (edge-node)"));

  clearClientSession();
  assert.equal(store.keygen.name, "");
  assert.equal(store.keygen.lastResult, null);
  setLocale("zh");
  assert.deepEqual(htmlSinks, []);
});

test("tab_credentials blocks duplicate concurrent submits on #issue-form and #policy-form, and ui-dev resolveStatic rejects dot/dir traversal", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;
  for (const id of ["issue-form", "issue-submit", "issue-label", "policy-form", "policy-submit", "policy-cred-id"]) {
    if (!byId.has(id)) document.createElement(id.endsWith("-form") ? "form" : "input").setAttribute("id", id);
  }

  const { bindCredentialDialogs } = await importWebModule("tab_credentials.js");
  let issueCalls = 0;
  let resolveIssue;
  let policyCalls = 0;
  let resolvePolicy;

  bindCredentialDialogs({
    onIssue: () => {
      issueCalls += 1;
      return new Promise((r) => { resolveIssue = r; });
    },
    onUpdatePolicy: () => {
      policyCalls += 1;
      return new Promise((r) => { resolvePolicy = r; });
    },
  });

  const pIssue1 = byId.get("issue-form").submit();
  assert.equal(byId.get("issue-submit").disabled, true);
  const pIssue2 = byId.get("issue-form").submit();
  assert.equal(issueCalls, 1, "concurrent #issue-form submit must be suppressed");
  resolveIssue({});
  await Promise.all([pIssue1, pIssue2]);
  assert.equal(byId.get("issue-submit").disabled, false);

  const pPol1 = byId.get("policy-form").submit();
  assert.equal(byId.get("policy-submit").disabled, true);
  const pPol2 = byId.get("policy-form").submit();
  assert.equal(policyCalls, 1, "concurrent #policy-form submit must be suppressed");
  resolvePolicy({});
  await Promise.all([pPol1, pPol2]);
  assert.equal(byId.get("policy-submit").disabled, false);

  // ui-dev resolveStatic checks regular files only and rejects '.', '..', and directories
  const uiDevUrl = pathToFileURL(path.join(ROOT_DIR, "scripts", "ui-dev.mjs")).href;
  const { resolveStatic } = await import(uiDevUrl);
  assert.equal(resolveStatic("/web/js/.", WEB_DIR), null);
  assert.equal(resolveStatic("/web/js/..", WEB_DIR), null);
  assert.equal(resolveStatic("/web/js/foo..bar.js", WEB_DIR), null);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "reach-uidev-static-"));
  try {
    fs.mkdirSync(path.join(tmpDir, "js", "dir.js"), { recursive: true });
    assert.equal(resolveStatic("/web/js/dir.js", tmpDir), null, "directory matching *.js must not resolve as static file");
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
  const okApp = resolveStatic("/web/js/app.js", WEB_DIR);
  assert.ok(okApp && okApp.file.endsWith(path.join("js", "app.js")));
  assert.deepEqual(htmlSinks, []);
});

test("R2 hardening: authEpoch blocks stale mutating callbacks after logout, settings/lifecycle guard double-submit, open modals re-localize, and ui-dev hardens proxy headers", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;
  for (const id of ["issue-form", "issue-submit", "issue-label", "token-dialog", "token-dialog-body"]) {
    if (!byId.has(id)) document.createElement(id.endsWith("-form") ? "form" : "div").setAttribute("id", id);
  }

  const { setLocale } = await importWebModule("i18n.js");
  const { store, clearClientSession } = await importWebModule("state.js");
  const { actions, handleCoreRestart, switchLocale } = await importWebModule("app.js");
  const { openEndpointModal } = await importWebModule("connect_editor.js");
  const { bindCredentialDialogs, openMcpTemplateDialog } = await importWebModule("tab_credentials.js");
  const { renderSettingsTab } = await importWebModule("tab_settings.js");

  setLocale("zh");
  store.session = "a".repeat(64);
  store.csrf = "b".repeat(64);
  store.state = { listen: "127.0.0.1:42373", boot_id: "b1", version: "0.4.10", clients: [] };

  // 1. #issue-form submit resolved AFTER clearClientSession() must NOT open #token-dialog over locked screen!
  let resolveSlowIssue;
  bindCredentialDialogs({
    onIssue: () => new Promise((r) => { resolveSlowIssue = r; }),
  });
  const slowIssuePromise = byId.get("issue-form").submit();
  clearClientSession();
  resolveSlowIssue({ token: "reach_secret_should_not_open", mode: "auto", surface: "auto" });
  await slowIssuePromise;
  assert.equal(byId.get("token-dialog").open, false, "stale onIssue after logout must never open #token-dialog");

  // 2. Re-login, test #config-form double-submit suppression and handleCoreRestart re-entrancy guard
  store.session = "c".repeat(64);
  store.csrf = "d".repeat(64);
  store.activeTab = "settings";
  store.state = { listen: "127.0.0.1:42373", boot_id: "b1", version: "0.4.10", clients: [] };
  store.configData = { listen: "127.0.0.1:42373", admin_listen: "127.0.0.1:42374", advanced: {} };

  let saveCfgCalls = 0;
  let resolveSaveCfg;
  renderSettingsTab({
    onSaveConfig: () => {
      saveCfgCalls += 1;
      return new Promise((r) => { resolveSaveCfg = r; });
    },
  });
  const pCfg1 = byId.get("config-form").submit();
  assert.equal(byId.get("cfg-save-btn").disabled, true);
  const pCfg2 = byId.get("config-form").submit();
  assert.equal(saveCfgCalls, 1, "concurrent #config-form submit must be suppressed");
  // Simulate logout mid-save: restartPending must NOT be mutated
  clearClientSession();
  resolveSaveCfg({ restart_required: true, changed_fields: ["listen"] });
  await Promise.all([pCfg1, pCfg2]);
  assert.equal(store.restartPending, false, "stale config save after logout must not mutate restartPending");
  assert.equal(byId.get("cfg-save-btn").disabled, false);

  // Lifecycle re-entrancy: handleCoreRestart returns false immediately while store.restarting is true
  store.restarting = true;
  let restartFetchCalls = 0;
  const skippedRestart = await handleCoreRestart({
    fetchFn: async () => {
      restartFetchCalls += 1;
      return { ok: true, status: 200, headers: { get: () => "application/json" }, json: async () => ({}) };
    },
  });
  assert.equal(skippedRestart, false);
  assert.equal(restartFetchCalls, 0);
  store.restarting = false;

  // 3. Open #endpoint-dialog & #token-dialog dynamically re-localize on switchLocale("en") while preserving input
  store.session = "e".repeat(64);
  store.csrf = "f".repeat(64);
  store.state = { listen: "127.0.0.1:42373", clients: [] };
  openEndpointModal(-1, { kind: "gateway", name: "my-gw", listen: "127.0.0.1:42400", peers: [] }, () => {});
  byId.get("endpoint-field-name").input("my-gw-edited");
  openMcpTemplateDialog({ token: "tok_abc", isFresh: true });
  assert.ok(byId.get("token-dialog-body").textContent.includes("一次性明文 Token"));

  switchLocale("en");
  assert.equal(byId.get("endpoint-field-name").value, "my-gw-edited");
  assert.ok(byId.get("endpoint-form").textContent.includes("Apply endpoint"));
  assert.ok(byId.get("token-dialog-body").textContent.includes("One-time plaintext Token"));
  setLocale("zh");

  // 4. ui-dev rewriteProxyResponseHeaders backfills missing security headers and rewrites case-insensitive loopback Location
  const uiDevUrl = pathToFileURL(path.join(ROOT_DIR, "scripts", "ui-dev.mjs")).href;
  const { DEV_PORT, rewriteProxyResponseHeaders } = await import(uiDevUrl);
  const rewritten = rewriteProxyResponseHeaders({
    Location: "HTTP://LOCALHOST:46174/api/state?x=1",
    "content-type": "application/json",
  });
  assert.equal(rewritten.location, `http://127.0.0.1:${DEV_PORT}/api/state?x=1`);
  assert.equal(rewritten["x-frame-options"], "DENY");
  assert.equal(rewritten["x-content-type-options"], "nosniff");
  assert.ok(rewritten["content-security-policy"].includes("default-src 'self'"));
  assert.ok(Boolean(actions));
  assert.deepEqual(htmlSinks, []);
});

test("Gateway v2 governance UI, Fleet modal preservation, Runtime cell telemetry, and ACM security flags", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { setLocale } = await importWebModule("i18n.js");
  const { store, clearClientSession } = await importWebModule("state.js");
  const {
    openEndpointModal,
    setGatewayDefaultPeer,
    setGatewayPeerPolicy,
    bumpGatewayPeerLeaseEpoch,
  } = await importWebModule("connect_editor.js");
  const { renderConnectTab } = await importWebModule("tab_connect.js");
  const { renderRuntimeTab } = await importWebModule("tab_runtime.js");
  const { serializeConfigForm, renderSettingsTab } = await importWebModule("tab_settings.js");

  setLocale("zh");

  // 1. Governance mutation helpers are pure and immutable
  const baseCfg = {
    target: "127.0.0.1:42373",
    endpoints: [
      {
        kind: "gateway",
        name: "gateway",
        listen: "127.0.0.1:42400",
        default_peer: "desktop",
        auth_token_file: "keys/gw.tok",
        fleet: { enabled: true, mode: "auto_default", surface: "split", lease_ttl_secs: 3600, lease_key_file: "keys/custom-fleet.key" },
        peers: [
          { name: "desktop", policy: "full", lease_epoch: 1, read_only_token_file: "keys/ro.tok" },
          { name: "laptop", policy: "full", lease_epoch: 0 },
        ],
      },
    ],
  };
  const nextDef = setGatewayDefaultPeer(baseCfg, 0, "laptop");
  assert.equal(nextDef.endpoints[0].default_peer, "laptop");
  assert.equal(baseCfg.endpoints[0].default_peer, "desktop");

  const nextPol = setGatewayPeerPolicy(baseCfg, 0, "desktop", "read_only");
  assert.equal(nextPol.endpoints[0].peers[0].policy, "read_only");

  const nextRev = bumpGatewayPeerLeaseEpoch(baseCfg, 0, "desktop");
  assert.equal(nextRev.endpoints[0].peers[0].lease_epoch, 2);

  // 2. Gateway endpoint modal preserves & edits fleet settings across kind switching
  let savedGw = null;
  openEndpointModal(0, baseCfg.endpoints[0], (_idx, ep) => { savedGw = ep; });
  byId.get("endpoint-field-fleet-mode").change("strict");
  byId.get("endpoint-field-fleet-surface").change("unified");
  byId.get("endpoint-field-fleet-ttl").input("1800");
  await byId.get("endpoint-form").onsubmit({ preventDefault() {} });
  assert.equal(savedGw.fleet.enabled, true);
  assert.equal(savedGw.fleet.mode, "strict");
  assert.equal(savedGw.fleet.surface, "unified");
  assert.equal(savedGw.fleet.lease_ttl_secs, 1800);
  assert.equal(savedGw.fleet.lease_key_file, "keys/custom-fleet.key");

  // 3. Connect tab renders Gateway Governance card with live RTT/circuit state & Fleet/Pinned templates
  store.state = { listen: "127.0.0.1:42373", connect_binary_available: true, clients: [] };
  store.connectData = { binary_available: true, config_exists: true, config: baseCfg };
  store.gatewayStatus = {
    gateways: [
      {
        name: "gateway",
        listen: "127.0.0.1:42400",
        reachable: true,
        status: {
          fleet_enabled: true,
          peers: [
            {
              name: "desktop",
              policy: "full",
              lease_epoch: 1,
              routes: [
                { label: "lan", healthy: true, circuit_state: "closed", last_rtt_ms: 4, cooldown_secs: 0 },
                { label: "relay", healthy: false, circuit_state: "half_open", last_rtt_ms: 88, cooldown_secs: 5 },
              ],
            },
          ],
        },
      },
    ],
  };
  renderConnectTab({});
  const connectText = collectText(byId.get("panel-connect"));
  assert.ok(connectText.includes("Gateway 节点治理与客户端模板"));
  assert.ok(connectText.includes("lan: closed 4ms"));
  assert.ok(connectText.includes("relay: half_open 88ms (5s)"));
  assert.ok(connectText.includes("/fleet/mcp"));

  // 4. Runtime tab renders Cell Telemetry & Token Savings card
  store.runtimeCells = {
    summary: {
      total_cells: 3,
      successful_cells: 3,
      failed_cells: 0,
      total_inner_tool_calls: 11,
      total_raw_intermediate_bytes: 40000,
      total_returned_bytes: 4000,
      total_estimated_tokens_saved: 9000,
      total_turns_collapsed: 8,
    },
    cells: [
      {
        cell_id: "c_abcdef",
        principal: "alice",
        ok: true,
        spilled: false,
        duration_ms: 42,
        tool_call_count: 4,
        raw_intermediate_bytes: 16000,
        returned_bytes: 800,
        estimated_tokens_saved: 3800,
        calls: [{ tool: "read", ok: true, duration_ms: 10, raw_bytes: 8000 }],
      },
    ],
  };
  renderRuntimeTab({});
  const runtimeText = collectText(byId.get("panel-runtime"));
  assert.ok(runtimeText.includes("Code Mode Cell 压缩与省 Token 遥测"));
  assert.ok(runtimeText.includes("c_abcdef"));
  assert.ok(runtimeText.includes("~3800 tok"));
  assert.ok(runtimeText.includes("已折叠 8 轮往返"));

  // 5. Settings form serializes protect_sensitive_reads & redact_secrets
  const ser = serializeConfigForm({
    listen: "127.0.0.1:42373",
    default_cwd: "/work",
    protect_sensitive_paths: true,
    protect_sensitive_reads: true,
    redact_secrets: true,
  });
  assert.equal(ser.advanced.protect_sensitive_reads, true);
  assert.equal(ser.advanced.redact_secrets, true);

  store.configData = {
    home_dir: "/home/u/.config/reach",
    detected_shells: ["bash"],
    config: { listen: "127.0.0.1:42373", default_cwd: "/work", advanced: { protect_sensitive_reads: true, redact_secrets: true } },
  };
  renderSettingsTab({}, { force: true });
  assert.equal(byId.get("cfg-protect-sensitive-reads").checked, true);
  assert.equal(byId.get("cfg-redact-secrets").checked, true);

  const { buildMetricsSection } = await importWebModule("metrics.js");
  const protoMetrics = buildMetricsSection({
    uptime_ms: 1000,
    by_agent: {
      constructor: { cells_total: 1, cells_completed: 1, inner_ops_total: 2, success_rate: 1.0 },
      toString: { cells_total: 1, cells_completed: 1, inner_ops_total: 1, success_rate: 1.0 },
    },
  });
  const protoText = collectText(protoMetrics);
  assert.ok(protoText.includes("constructor"), protoText);
  assert.ok(!protoText.includes("function Object()"), protoText);

  clearClientSession();
  assert.equal(store.gatewayStatus, null);
  assert.equal(store.runtimeCells, null);
  assert.deepEqual(htmlSinks, []);
});


test("telemetry_v2_ui_csp_zero_inline_style_and_zero_html_sink", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { store } = await importWebModule("state.js");
  const { buildMetricsSection } = await importWebModule("metrics.js");
  const { renderRuntimeTab } = await importWebModule("tab_runtime.js");
  const { renderSettingsTab, serializeConfigForm } = await importWebModule("tab_settings.js");

  // 1. Config serialization covers `advanced.telemetry` ("local" default | "off")
  const cfgDefault = serializeConfigForm({ listen: "127.0.0.1:42373", default_cwd: "/work" });
  assert.equal(cfgDefault.advanced.telemetry, "local");
  const cfgOff = serializeConfigForm({ listen: "127.0.0.1:42373", default_cwd: "/work", telemetry: "off" });
  assert.equal(cfgOff.advanced.telemetry, "off");

  // 2. Populate rich Telemetry v2 query + A-vs-B comparison payload
  const v2Query = {
    telemetry_mode: "local",
    env_forced_off: false,
    current_version: "0.5.0",
    current_git_sha: "509833c",
    db_exists: true,
    dropped_events: 0,
    available_versions: [
      { reach_version: "0.4.13", git_sha: "e13b073", first_ts_ms: 1700000000000, last_ts_ms: 1700086400000, events_count: 40, cells_total: 35 },
      { reach_version: "0.5.0", git_sha: "509833c", first_ts_ms: 1700172800000, last_ts_ms: 1700259200000, events_count: 60, cells_total: 50 },
    ],
    hero: {
      events_total: 60,
      cells_total: 50,
      cells_ok: 48,
      inner_ops_total: 165,
      turns_saved: 115,
      direct_tokens_saved: 18400,
      context_replay_tokens_saved_floor: 94200,
      total_tokens_saved_floor: 112600,
      avg_ops_per_cell: 3.3,
      cell_success_rate: 0.96,
      op_success_rate: 0.975,
      failed_events_total: 4,
      recovered_1turn_total: 3,
      recovery_1turn_rate: 0.75,
      raw_bytes_total: 98000,
      out_bytes_total: 24400,
      compression_savings_ratio: 0.751,
      delta: {
        basis: "prev_version",
        basis_label: "vs v0.4.13",
        turns_saved_pct: 42.5,
        tokens_saved_pct: 68.0,
        ops_per_cell_diff: 0.85,
        success_rate_pp: 4.2,
        recovery_rate_pp: 25.0,
      },
    },
    series: [
      { bucket_key: "2027-01-01", label: "01-01", ts_ms: 1700000000000, calls: 40, cells_total: 35, errors: 4, error_rate: 0.1, tokens_saved: 42000, avg_ops_per_cell: 2.45 },
      { bucket_key: "2027-01-02", label: "01-02", ts_ms: 1700172800000, calls: 60, cells_total: 50, errors: 2, error_rate: 0.033, tokens_saved: 112600, avg_ops_per_cell: 3.3 },
    ],
    release_markers: [
      { reach_version: "0.4.13", git_sha: "e13b073", first_ts_ms: 1700000000000, bucket_index: 0 },
      { reach_version: "0.5.0", git_sha: "509833c", first_ts_ms: 1700172800000, bucket_index: 1 },
    ],
    errors: [
      { err_cat: "edit_failure", err_sub: "occ_unread_required", count: 3, share: 0.75, primary_tip: "occ_read_first", recovered_count: 3, recovery_1turn_rate: 1.0 },
      { err_cat: "js_syntax", err_sub: "multiline_write_quote_escape", count: 1, share: 0.25, primary_tip: "inputs_multiline", recovered_count: 0, recovery_1turn_rate: 0.0 },
    ],
    tips: [
      { tip_emitted: "occ_read_first", emitted_count: 3, recovered_count: 3, recovery_1turn_rate: 1.0 },
    ],
    sequences: [
      { seq_motif: "Read+->Edit->Shell", count: 22, share: 0.55, avg_dur_ms: 410, error_rate: 0.045, avg_ops: 4.2 },
    ],
    param_matrix: {
      read: [
        {
          param_key: "path",
          total_calls: 40,
          present_calls: 40,
          usage_rate: 1.0,
          error_calls: 1,
          error_rate: 0.025,
          by_agent: { claude_code: { total_calls: 40, present_calls: 40, usage_rate: 1.0, error_calls: 1, error_rate: 0.025 } },
        },
        {
          param_key: "byte_offset",
          total_calls: 40,
          present_calls: 0,
          usage_rate: 0.0,
          error_calls: 0,
          error_rate: 0.0,
          by_agent: {},
        },
        {
          param_key: "since_sha256",
          total_calls: 40,
          present_calls: 4,
          usage_rate: 0.1,
          error_calls: 2,
          error_rate: 0.5,
          by_agent: { codex: { total_calls: 10, present_calls: 4, usage_rate: 0.4, error_calls: 2, error_rate: 0.5 } },
        },
      ],
    },
    idioms: {
      exec_cells_total: 50,
      op_calls_total: 165,
      pos_calls: 99,
      obj_calls: 66,
      pos_rate: 0.6,
      shell_flavors: { pwsh: 18, bash: 6 },
      items: [
        { id: "promise_all", count: 25, rate: 0.5 },
        { id: "inputs", count: 20, rate: 0.4 },
        { id: "raw_obj", count: 40, rate: 0.8 },
      ],
    },
  };

  const v2Compare = {
    ready: true,
    available_versions: v2Query.available_versions,
    cohort_a: { label: "v0.4.13", version: "0.4.13", cells_total: 35 },
    cohort_b: { label: "v0.5.0", version: "0.5.0", cells_total: 50 },
    diffs: [
      { metric_id: "avg_ops_per_cell", unit: "ratio", higher_is_better: true, val_a: 2.45, val_b: 3.3, delta: 0.85, improved: true },
      { metric_id: "error_rate", unit: "pct", higher_is_better: false, val_a: 0.1, val_b: 0.033, delta: -0.067, improved: true },
      { metric_id: "recovery_1turn_rate", unit: "pct", higher_is_better: true, val_a: 0.5, val_b: 0.75, delta: 0.25, improved: true },
    ],
  };

  function assertZeroInlineStylesInTree(node) {
    if (!node || typeof node !== "object") return;
    assert.equal(node.getAttribute?.("style") ?? null, null, `unexpected inline style on <${node.tagName}>`);
    for (const attr of ["d", "x", "y", "width", "height", "x1", "y1", "x2", "y2", "cx", "cy"]) {
      const v = node.getAttribute?.(attr);
      if (v !== null && v !== undefined) {
        assert.ok(!String(v).includes("NaN") && !String(v).includes("Infinity"), `invalid SVG ${attr}=${v}`);
      }
    }
    for (const child of node.children || []) {
      assertZeroInlineStylesInTree(child);
    }
  }

  // View A (Diagnosis + Version A vs B Diff + SVG Release Vertical Markers)
  store.telemetryV2 = {
    query: v2Query,
    compare: v2Compare,
    window: "30d",
    version: "all",
    agent: "all",
    compareEnabled: true,
    verA: "0.4.13",
    verB: "0.5.0",
    trendMode: "calls_err",
    subView: "diagnosis",
    paramOp: "read",
  };
  store.metrics = { uptime_ms: 5000, code_mode: { cells_total: 50, inner_ops_total: 165 }, ergonomics: {} };
  store.configData = { home_dir: "/home/u/.reach", config: { listen: "127.0.0.1:42373", default_cwd: "/w", advanced: { telemetry: "off" } } };

  renderSettingsTab({}, { force: true });
  assert.equal(byId.get("cfg-telemetry").value, "off");

  const viewANode = buildMetricsSection(store.metrics, { v2: store.telemetryV2 });
  assertZeroInlineStylesInTree(viewANode);
  const viewAText = collectText(viewANode);
  assert.ok(viewAText.includes("本地 SQLite · 零外发"));
  assert.ok(viewAText.includes("112.6k"), `expected 112.6k total tokens saved: ${viewAText}`);
  assert.ok(viewAText.includes("\u25B2 v0.5.0"), "missing SVG vertical release marker ▲ v0.5.0");
  assert.ok(viewAText.includes("Version A vs B 并排演进对比"));
  assert.ok(viewAText.includes("occ_unread_required"));
  assert.ok(viewAText.includes("occ_read_first"));

  // View B (Sequence Chip Flow + Parameter Presence Heatmap + Idiom Bars)
  const viewBNode = buildMetricsSection(store.metrics, {
    v2: { ...store.telemetryV2, subView: "preferences", trendMode: "tokens_ops" },
  });
  assertZeroInlineStylesInTree(viewBNode);
  const viewBText = collectText(viewBNode);
  assert.ok(viewBText.includes("Read+"), `expected Read+ sequence chip: ${viewBText}`);
  assert.ok(viewBText.includes("byte_offset") && viewBText.includes("0 使用"), "expected unused parameter tag");
  assert.ok(viewBText.includes("since_sha256") && viewBText.includes("高危"), "expected high-error parameter tag");
  assert.ok(viewBText.includes("Promise.all 并发编排"));
  assert.ok(viewBText.includes("shell:pwsh (18)"));

  // Single-point, colliding markers, NaN bucket_index & B/T compact tier checks (zero NaN/Infinity)
  const { formatCompactCount } = await importWebModule("charts.js");
  assert.equal(formatCompactCount(2_500_000_000), "2.50B");
  assert.equal(formatCompactCount(1_250_000_000_000), "1.25T");
  const collidingNode = buildMetricsSection(store.metrics, {
    v2: {
      ...store.telemetryV2,
      query: {
        ...v2Query,
        series: [v2Query.series[0]],
        release_markers: [
          { reach_version: "0.4.11", git_sha: "1111111", first_ts_ms: 1, bucket_index: 0 },
          { reach_version: "0.4.12", git_sha: "2222222", first_ts_ms: 2, bucket_index: 0 },
          { reach_version: "0.4.13", git_sha: "3333333", first_ts_ms: 3, bucket_index: Number.NaN },
        ],
      },
    },
  });
  assertZeroInlineStylesInTree(collidingNode);

  // Toggling compareEnabled=false MUST hide #obs-version-diff even when v2Compare.ready === true
  const compareOffNode = buildMetricsSection(store.metrics, {
    v2: { ...store.telemetryV2, compareEnabled: false },
  });
  assert.ok(
    !collectText(compareOffNode).includes("Version A vs B 并排演进对比"),
    "compareEnabled=false must hide Version A vs B diff card even when compare cache is ready",
  );

  // REACH_TELEMETRY=off env override surfaces explicit warning in both L1 Command Strip & Settings form
  store.telemetryV2.query = { ...v2Query, telemetry_mode: "off", env_forced_off: true };
  renderRuntimeTab({});
  renderSettingsTab({}, { force: true });
  assert.ok(
    collectText(byId.get("obs-privacy-badge")).includes("REACH_TELEMETRY=off"),
    "L1 privacy badge must indicate REACH_TELEMETRY=off override",
  );
  assert.ok(
    collectText(byId.get("config-form")).includes("REACH_TELEMETRY=off"),
    "Settings config form must indicate REACH_TELEMETRY=off override",
  );

  // Expanded #obs-runtime-details accordion stays open across 5s background polls,
  // AND manually collapsing it is respected on subsequent updates!
  byId.get("obs-runtime-details").open = true;
  renderRuntimeTab({}, { fromPoll: true });
  assert.equal(
    byId.get("obs-runtime-details").open,
    true,
    "#obs-runtime-details open state must survive background poll renders",
  );
  let refreshCalls = 0;
  renderRuntimeTab({ onRefreshMetrics: () => { refreshCalls += 1; } }, { fromPoll: true });
  // Manually collapse AFTER renderRuntimeTab captured prevRuntimeOpen=true, then trigger a local non-refetch toggle:
  byId.get("obs-runtime-details").open = false;
  byId.get("obs-compare-toggle").click();
  assert.equal(
    byId.get("obs-runtime-details").open,
    false,
    "manually collapsed #obs-runtime-details must NOT reopen on local subview/compare toggle",
  );

  // Turning compare OFF, changing filter (invalidates compare cache), and turning compare ON triggers refetch
  store.telemetryV2.compareEnabled = true;
  renderRuntimeTab({ onRefreshMetrics: () => { refreshCalls += 1; } });
  byId.get("obs-compare-toggle").click();
  assert.equal(store.telemetryV2.compareEnabled, false);
  byId.get("obs-agent-select").change("codex");
  assert.equal(store.telemetryV2.compare, null, "changing filter must invalidate stale compare cache");
  const prevRefreshes = refreshCalls;
  byId.get("obs-compare-toggle").click();
  assert.equal(store.telemetryV2.compareEnabled, true);
  assert.equal(refreshCalls, prevRefreshes + 1, "re-enabling compare must refetch fresh A vs B data");

  // When 3+ versions exist and compare cache is not loaded yet, Version A dropdown defaults
  // to the second-to-last version (matching backend default `len - 2` vs `len - 1`).
  const threeVersNode = buildMetricsSection(store.metrics, {
    v2: {
      ...store.telemetryV2,
      compareEnabled: true,
      compare: null,
      verA: "",
      verB: "",
      query: {
        ...v2Query,
        available_versions: [
          { reach_version: "0.4.11", git_sha: "1111111", first_ts_ms: 1, last_ts_ms: 2, events_count: 5, cells_total: 5 },
          { reach_version: "0.4.12", git_sha: "2222222", first_ts_ms: 3, last_ts_ms: 4, events_count: 5, cells_total: 5 },
          { reach_version: "0.5.0", git_sha: "3333333", first_ts_ms: 5, last_ts_ms: 6, events_count: 5, cells_total: 5 },
        ],
      },
    },
  });
  const selANode = byId.get("obs-compare-ver-a");
  const selectedOptA = (selANode?.children || []).find(
    (o) => typeof o?.getAttribute === "function" && o.getAttribute("selected") !== null,
  );
  assert.equal(
    selectedOptA?.value,
    "0.4.12",
    "Version A fallback must match backend default (second-to-last version)",
  );

  // Unified 5-Tab routing (#observatory/#metrics/#logs aliases -> runtime), 4 subviews, M1 dialect/prompt_style config form + dirty pill,
  // and CSP-safe interactive SVG trend hover tooltip
  const { parseTabFromHash } = await importWebModule("state.js");
  assert.equal(parseTabFromHash("#observatory"), "runtime");
  assert.equal(parseTabFromHash("#metrics"), "runtime");
  assert.equal(parseTabFromHash("#logs"), "runtime");
  assert.equal(parseTabFromHash("#settings"), "settings");
  byId.get("runtime-subtab-logs").click();
  assert.equal(store.runtimeSubView, "logs");
  assert.equal(byId.get("runtime-view-logs").hidden, false);
  assert.equal(byId.get("runtime-view-telemetry").hidden, true);
  byId.get("runtime-subtab-live").click();
  assert.equal(store.runtimeSubView, "live");
  assert.equal(byId.get("runtime-view-live").hidden, false);
  byId.get("runtime-subtab-diagnosis").click();
  assert.equal(store.runtimeSubView, "diagnosis");
  const { clearClientSession } = await importWebModule("state.js");
  store.runtimeSubView = "logs";
  clearClientSession({ removeItem() {} });
  assert.equal(store.runtimeSubView, "diagnosis", "clearClientSession must reset runtimeSubView");

  const cfgM1 = serializeConfigForm({
    listen: "127.0.0.1:42373",
    default_cwd: "/work",
    telemetry: "local",
    dialect: "codex",
    prompt_style: "lean",
  });
  assert.equal(cfgM1.advanced.dialect, "codex");
  assert.equal(cfgM1.advanced.prompt_style, "lean");
  assert.equal(byId.get("cfg-dirty-pill").hidden, true);
  byId.get("config-form").input();
  assert.equal(byId.get("cfg-dirty-pill").hidden, false, "editing config form must reveal #cfg-dirty-pill");

  const findNodesByClass = (node, cls, out = []) => {
    if (!node || typeof node !== "object") return out;
    const c = String(node.getAttribute?.("class") || node.className || "");
    if (c.split(/\s+/).includes(cls)) out.push(node);
    for (const ch of node.children || []) findNodesByClass(ch, cls, out);
    return out;
  };
  const hitBands = findNodesByClass(viewANode, "obs-hit-band");
  const tooltips = findNodesByClass(viewANode, "obs-svg-tooltip");
  assert.ok(hitBands.length >= 2, "trend chart must render interactive SVG hit bands");
  assert.equal(tooltips.length, 1, "trend chart must render native SVG floating tooltip group");
  // Trigger hover on first bucket via event listener if attached
  const firstBand = hitBands[0];
  assert.ok(firstBand.getAttribute("tabindex") === "0", "SVG hit bands must be keyboard-focusable");
  assertZeroInlineStylesInTree(viewANode);

  // Malformed duration/calls in outer_tools never produce NaN SVG rect width
  const malformedMetricsNode = buildMetricsSection(
    {
      ...store.metrics,
      outer_tools: { Exec: { calls: 5, errors: -1, total_duration_ms: Number.NaN } },
    },
    { v2: store.telemetryV2 },
  );
  assertZeroInlineStylesInTree(malformedMetricsNode);

  assert.deepEqual(htmlSinks, []);
});

test("settings 2-col layout, smart on-demand release check, draft preservation, and streamlined MCP modal", async () => {
  globalThis.__REACH_TEST_MODE__ = true;
  const { document, byId, htmlSinks } = createFakeDom();
  globalThis.document = document;

  const { store, clearClientSession } = await importWebModule("state.js");
  const { checkLatestRelease } = await importWebModule("api.js");
  const { renderSettingsTab } = await importWebModule("tab_settings.js");
  const { openMcpTemplateDialog } = await importWebModule("tab_credentials.js");

  store.session = "a".repeat(64);
  store.csrf = "b".repeat(64);
  store.state = {
    version: "0.4.15",
    local_mcp: "http://127.0.0.1:42373/mcp",
    home_dir: "/work/home",
    upgrade_active: false,
    upgrade_status: null,
    rollback_available: false,
  };
  store.configData = {
    home_dir: "/work/home",
    detected_shells: ["pwsh"],
    config: {
      listen: "127.0.0.1:42373",
      default_cwd: "/work",
      allowed_hosts: ["pc.example.com"],
      advanced: {},
    },
  };
  store.upgradeCheck = { loading: false, data: null, error: "" };

  const findAllByClass = (node, cls, out = []) => {
    if (!node || typeof node !== "object") return out;
    const classes = String(node.getAttribute?.("class") || node.className || "").split(/\s+/);
    if (classes.includes(cls)) out.push(node);
    for (const ch of node.children || []) findAllByClass(ch, cls, out);
    return out;
  };

  let checkCalls = [];
  let upgradePayloads = [];
  const actions = {
    onCheckUpgrade: (opts) => checkCalls.push(opts),
    onUpgradeCore: async (payload) => { upgradePayloads.push(payload); },
  };

  renderSettingsTab(actions);
  const panel = byId.get("panel-settings");
  assert.equal(findAllByClass(panel, "settings-layout").length, 1, "settings must render 2-column .settings-layout");
  assert.equal(findAllByClass(panel, "settings-main").length, 1);
  assert.equal(findAllByClass(panel, "settings-aside").length, 1);
  assert.ok(findAllByClass(panel, "field-label-row").length >= 10, "config fields must use de-noised .field-label-row");

  const customVer = byId.get("upgrade-custom-ver");
  assert.ok(customVer, "manual version disclosure missing");
  assert.equal(Boolean(customVer.open), false, "manual version tag must be collapsed by default");
  assert.ok(byId.get("upgrade-version-input"), "manual version input must remain mounted inside disclosure");

  const submitBtn = byId.get("upgrade-submit-btn");
  assert.ok(submitBtn.className.includes("quiet"), "upgrade submit should be secondary quiet when no update is detected");
  byId.get("upgrade-check-btn").click();
  assert.deepEqual(checkCalls, [{ force: false }]);

  // Dirty config draft must survive smart update check result + poll refresh
  byId.get("config-form").input();
  assert.equal(byId.get("cfg-dirty-pill").hidden, false);

  store.upgradeCheck = {
    loading: false,
    error: "",
    data: {
      current_version: "0.4.15",
      latest_version: "0.4.16",
      latest_tag: "v0.4.16",
      update_available: true,
      published_at: "2026-04-12T10:00:00Z",
      release_url: "https://github.com/Teens-in-Times/reach-mcp/releases/tag/v0.4.16",
    },
  };
  store.state.upgrade_status = { operation: "upgrade", phase: "swapping", to_version: "v0.4.16", core_only: true };
  renderSettingsTab(actions, { fromPoll: true });

  assert.equal(byId.get("cfg-dirty-pill").hidden, false, "update check re-render must preserve dirty config draft");
  assert.ok(byId.get("upgrade-check-wrap").textContent.includes("v0.4.16"));
  assert.ok(submitBtn.className.includes("primary"), "detected newer version must promote upgrade CTA to primary");
  assert.ok(submitBtn.textContent.includes("v0.4.16"));
  assert.equal(findAllByClass(byId.get("settings-upgrade-status-wrap"), "upgrade-stages").length, 1, "active upgrade must show 3-stage stepper");

  await byId.get("upgrade-form").submit();
  assert.deepEqual(upgradePayloads, [{ core_only: true, version: "v0.4.16" }]);

  // checkLatestRelease hits the explicit read-only backend route
  const checkUrls = [];
  const checkRes = await checkLatestRelease({ force: true }, async (url) => {
    checkUrls.push(url);
    return { ok: true, status: 200, json: async () => ({ update_available: false, latest_tag: "v0.4.15" }) };
  });
  assert.deepEqual(checkUrls, ["/api/service/upgrade/check?force=1"]);
  assert.equal(checkRes.latest_tag, "v0.4.15");

  // Streamlined MCP modal: URL presets + collapsed advanced header overrides by default
  openMcpTemplateDialog({ token: "tok_demo_123" });
  const advHeaders = byId.get("mcp-adv-headers");
  assert.ok(advHeaders, "#mcp-adv-headers disclosure missing");
  assert.equal(Boolean(advHeaders.open), false, "advanced headers must be collapsed when mode/surface are auto");

  const presetChips = findAllByClass(byId.get("token-dialog-body"), "mcp-preset-chip");
  assert.ok(presetChips.length >= 2, "MCP modal must surface local + configured host URL preset chips");
  const proxyChip = presetChips.find((c) => c.getAttribute("data-mcp-preset-url") === "https://pc.example.com/mcp");
  assert.ok(proxyChip, "allowed_hosts entry must appear as one-click URL preset chip");
  proxyChip.click();
  assert.equal(byId.get("mcp-custom-url").value, "https://pc.example.com/mcp");
  assert.ok(byId.get("mcp-config-output").textContent.includes("https://pc.example.com/mcp"));

  // Custom mode/surface auto-expands advanced headers disclosure
  openMcpTemplateDialog({ token: "tok_demo_123", mode: "remote" });
  assert.equal(byId.get("mcp-adv-headers").open, true, "custom mode must auto-expand #mcp-adv-headers");

  clearClientSession({ removeItem() {} });
  assert.equal(store.upgradeCheck.data, null, "clearClientSession must reset upgradeCheck cache");
  const assertNoStyle = (n) => {
    if (!n || typeof n !== "object") return;
    assert.equal(n.getAttribute?.("style") ?? null, null, "strict CSP forbids inline style attributes");
    for (const ch of n.children || []) assertNoStyle(ch);
  };
  assertNoStyle(panel);
  assertNoStyle(byId.get("token-dialog-body"));
  assert.deepEqual(htmlSinks, []);
});
