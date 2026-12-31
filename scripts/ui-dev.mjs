#!/usr/bin/env node
// Zero-dependency local UI lab: serves target/ui-lab/web live from disk, proxies
// /api + /health to a temporary Reach Core instance, and hot-swaps CSS or reloads on edits.
import { spawn, spawnSync } from "node:child_process";
import fs from "node:fs";
import http from "node:http";
import path from "node:path";
import { fileURLToPath } from "node:url";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const BIN = path.join(ROOT, "target", "debug", process.platform === "win32" ? "reach.exe" : "reach");
const LAB_DIR = path.join(ROOT, "target", "ui-lab");
// Run the lab backend from a copy so a live preview never locks target/debug/reach.exe
// and block `cargo build` / `cargo test` on Windows.
const LAB_BIN = path.join(LAB_DIR, process.platform === "win32" ? "reach-lab.exe" : "reach-lab");
const LAB_WEB = path.join(LAB_DIR, "web");
const LAB_HOME = path.join(LAB_DIR, "home");
const SELF_FILE = fileURLToPath(import.meta.url);
const MCP_PORT = 46173;
const BACKEND_PORT = 46174;
export const DEV_PORT = 46380;
export const UPSTREAM_ORIGIN = `http://127.0.0.1:${BACKEND_PORT}`;
const ALLOWED_DEV_HOSTS = new Set([
  `127.0.0.1:${DEV_PORT}`,
  `localhost:${DEV_PORT}`,
  `[::1]:${DEV_PORT}`,
]);
const ALLOWED_DEV_ORIGINS = new Set([
  `http://127.0.0.1:${DEV_PORT}`,
  `http://localhost:${DEV_PORT}`,
  `http://[::1]:${DEV_PORT}`,
]);
const args = new Set(process.argv.slice(2));

export function isAllowedDevHost(hostHeader) {
  return typeof hostHeader === "string" && ALLOWED_DEV_HOSTS.has(hostHeader.trim().toLowerCase());
}

export function isSameOriginBrowserRequest(headers = {}) {
  const sfs = headers["sec-fetch-site"];
  if (Array.isArray(sfs)) return false;
  if (typeof sfs === "string") {
    const norm = sfs.trim().toLowerCase();
    if (norm !== "none" && norm !== "same-origin") return false;
  }
  const origin = headers.origin;
  if (Array.isArray(origin)) return false;
  if (typeof origin === "string" && !ALLOWED_DEV_ORIGINS.has(origin.trim().toLowerCase())) {
    return false;
  }
  return true;
}

export function rewriteProxyHeaders(rawHeaders = {}) {
  const headers = { ...rawHeaders };
  headers.host = `127.0.0.1:${BACKEND_PORT}`;
  if (typeof headers.origin === "string") {
    const normOrigin = headers.origin.trim().toLowerCase();
    if (ALLOWED_DEV_ORIGINS.has(normOrigin)) {
      headers.origin = UPSTREAM_ORIGIN;
    }
  }
  if (typeof headers.referer === "string") {
    const ref = headers.referer.trim();
    const lowerRef = ref.toLowerCase();
    for (const allowedOrigin of ALLOWED_DEV_ORIGINS) {
      if (lowerRef === allowedOrigin || lowerRef.startsWith(`${allowedOrigin}/`)) {
        headers.referer = `${UPSTREAM_ORIGIN}${ref.slice(allowedOrigin.length)}`;
        break;
      }
    }
  }
  return headers;
}

export function buildBrowserOpenCommand(targetUrl, platform = process.platform) {
  if (platform === "win32") {
    return { cmd: "cmd.exe", args: ["/d", "/s", "/c", "start", "", targetUrl] };
  }
  if (platform === "darwin") {
    return { cmd: "open", args: [targetUrl] };
  }
  return { cmd: "xdg-open", args: [targetUrl] };
}

const SECURITY_HEADERS = {
  "content-security-policy":
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
  "x-frame-options": "DENY",
  "x-content-type-options": "nosniff",
  "referrer-policy": "no-referrer",
  "cache-control": "no-store",
};

const UPSTREAM_LOOPBACK_ORIGINS = [
  `http://127.0.0.1:${BACKEND_PORT}`,
  `http://localhost:${BACKEND_PORT}`,
  `http://[::1]:${BACKEND_PORT}`,
];

export function rewriteProxyResponseHeaders(upHeaders = {}) {
  const outHeaders = {};
  for (const [k, v] of Object.entries(upHeaders)) {
    outHeaders[k.toLowerCase()] = v;
  }
  for (const [secKey, secVal] of Object.entries(SECURITY_HEADERS)) {
    if (secKey === "cache-control") continue;
    if (outHeaders[secKey] === undefined) {
      outHeaders[secKey] = secVal;
    }
  }
  if (typeof outHeaders.location === "string") {
    const loc = outHeaders.location;
    const lowerLoc = loc.toLowerCase();
    for (const upOrigin of UPSTREAM_LOOPBACK_ORIGINS) {
      if (lowerLoc === upOrigin || lowerLoc.startsWith(`${upOrigin}/`) || lowerLoc.startsWith(`${upOrigin}?`) || lowerLoc.startsWith(`${upOrigin}#`)) {
        outHeaders.location = `http://127.0.0.1:${DEV_PORT}${loc.slice(upOrigin.length)}`;
        break;
      }
    }
  }
  return outHeaders;
}

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

function runBin(binArgs, { quiet = true } = {}) {
  const res = spawnSync(LAB_BIN, binArgs, {
    encoding: "utf8",
    stdio: quiet ? ["ignore", "pipe", "pipe"] : "inherit",
    windowsHide: true,
  });
  if (res.error) throw res.error;
  return res;
}

function ensureLabBinary() {
  if (!fs.existsSync(BIN)) {
    throw new Error(`Missing ${path.relative(ROOT, BIN)}; build reach-core once before running the lab.`);
  }
  fs.mkdirSync(LAB_DIR, { recursive: true });
  try {
    fs.copyFileSync(BIN, LAB_BIN);
  } catch (err) {
    // A previous lab backend may still be running from LAB_BIN; reuse it if it is healthy.
    if (!fs.existsSync(LAB_BIN)) throw err;
    console.warn(`[ui-dev] could not refresh ${path.relative(ROOT, LAB_BIN)} (${err.code || err.message}); using existing copy`);
  }
}

function ensureLabWeb() {
  if (args.has("--reset") && fs.existsSync(LAB_WEB)) {
    fs.rmSync(LAB_WEB, { recursive: true, force: true });
  }
  if (!fs.existsSync(LAB_WEB)) {
    fs.mkdirSync(LAB_DIR, { recursive: true });
    fs.cpSync(path.join(ROOT, "web"), LAB_WEB, { recursive: true });
    console.log(`[ui-dev] lab initialized from web/ -> ${path.relative(ROOT, LAB_WEB)}`);
  }
}

function ensureHome() {
  if (!fs.existsSync(LAB_BIN)) {
    throw new Error(`Missing ${path.relative(ROOT, LAB_BIN)}; build reach-core once before running the lab.`);
  }
  if (!fs.existsSync(path.join(LAB_HOME, "config.json"))) {
    fs.mkdirSync(LAB_HOME, { recursive: true });
    const init = runBin([
      "init", "-H", LAB_HOME,
      "--listen", `127.0.0.1:${MCP_PORT}`,
      "--admin-listen", `127.0.0.1:${BACKEND_PORT}`,
      "--with-connect",
      "--cwd", ROOT,
    ]);
    if (init.status !== 0) {
      throw new Error(`reach init failed: ${(init.stderr || "").trim() || `exit ${init.status}`}`);
    }
    const seeds = [
      ["claude-desktop", "Claude Desktop", "full", "30d"],
      ["ci-readonly", "CI 只读巡检", "read", "7d"],
      ["old-laptop", "旧笔记本", "write", "1h"],
    ];
    for (const [principal, label, preset, ttl] of seeds) {
      runBin([
        "token", "issue", "-H", LAB_HOME,
        "--principal", principal, "--label", label, "--preset", preset, "--ttl", ttl,
      ]);
    }
    const listed = runBin(["token", "list", "-H", LAB_HOME]).stdout || "[]";
    try {
      const items = JSON.parse(listed);
      const stale = items.find((item) => item.principal === "old-laptop");
      if (stale?.id) runBin(["token", "revoke", "-H", LAB_HOME, stale.id]);
    } catch {
      // Seed best-effort; UI still works with whatever was created.
    }
    console.log(`[ui-dev] seeded preview home -> ${path.relative(ROOT, LAB_HOME)}`);
  }
}

async function backendOnline() {
  try {
    const res = await fetch(`${UPSTREAM_ORIGIN}/health`, { signal: AbortSignal.timeout(800) });
    return res.ok;
  } catch {
    return false;
  }
}

async function ensureBackend() {
  if (await backendOnline()) return null;
  const child = spawn(LAB_BIN, ["serve", "-H", LAB_HOME], {
    stdio: "ignore",
    windowsHide: true,
  });
  for (let i = 0; i < 80; i += 1) {
    await sleep(150);
    if (await backendOnline()) return child;
  }
  child.kill();
  throw new Error(`Preview backend did not become healthy on ${UPSTREAM_ORIGIN}`);
}

export function resolveStatic(pathname, labWebDir = LAB_WEB) {
  if (pathname === "/" || pathname === "/index.html") {
    const file = path.join(labWebDir, "index.html");
    try {
      const realBase = fs.realpathSync(labWebDir);
      const realFile = fs.realpathSync(file);
      if (!realFile.startsWith(`${realBase}${path.sep}`) || !fs.statSync(realFile).isFile()) {
        return null;
      }
      return { file: realFile, type: "text/html; charset=utf-8", html: true };
    } catch {
      return null;
    }
  }
  const match = /^\/web\/(js|css)\/([A-Za-z0-9._-]+)$/.exec(pathname);
  if (!match) return null;
  const [, kind, name] = match;
  if (name === "." || name === ".." || name.includes("..")) return null;
  const baseDir = path.resolve(labWebDir, kind);
  const file = path.resolve(baseDir, name);
  if (!file.startsWith(`${baseDir}${path.sep}`)) return null;
  try {
    const realBase = fs.realpathSync(baseDir);
    const realFile = fs.realpathSync(file);
    if (!realFile.startsWith(`${realBase}${path.sep}`) || !fs.statSync(realFile).isFile()) {
      return null;
    }
    return {
      file: realFile,
      type: kind === "js" ? "text/javascript; charset=utf-8" : "text/css; charset=utf-8",
    };
  } catch {
    return null;
  }
}

const LIVE_CLIENT = `(() => {
  const source = new EventSource("/__events");
  source.addEventListener("change", (event) => {
    let msg = {};
    try { msg = JSON.parse(event.data); } catch { return; }
    if (msg.type === "css" && msg.name) {
      for (const link of [...document.querySelectorAll('link[rel="stylesheet"]')]) {
        const rawHref = link.getAttribute("href") || "";
        const baseHref = rawHref.split("?")[0];
        if (!baseHref.endsWith("/web/css/" + msg.name)) continue;
        const next = link.cloneNode();
        next.href = baseHref + "?v=" + Date.now();
        next.onload = () => link.remove();
        next.onerror = () => next.remove();
        link.parentNode.insertBefore(next, link.nextSibling);
      }
      return;
    }
    location.reload();
  });
})();
`;

const sseClients = new Set();
function broadcast(payload) {
  const frame = `event: change\ndata: ${JSON.stringify(payload)}\n\n`;
  for (const client of sseClients) {
    try {
      client.write(frame);
    } catch {
      sseClients.delete(client);
    }
  }
}

function watchLab() {
  let pending = new Set();
  let timer = null;
  const flush = () => {
    const changed = [...pending];
    pending = new Set();
    timer = null;
    if (changed.length === 0) return;
    console.log(`[ui-dev] changed: ${changed.join(", ")}`);
    const cssOnly = changed.every((name) => name.endsWith(".css"));
    if (cssOnly) {
      for (const name of changed) broadcast({ type: "css", name: path.basename(name) });
    } else {
      broadcast({ type: "reload" });
    }
  };
  const watcher = fs.watch(LAB_WEB, { recursive: true }, (_event, filename) => {
    if (!filename) return;
    const clean = String(filename).replace(/\\/g, "/");
    const ext = path.extname(clean).toLowerCase();
    if (![".css", ".js", ".html"].includes(ext)) return;
    pending.add(clean);
    if (timer) clearTimeout(timer);
    timer = setTimeout(flush, 90);
  });
  watcher.on("error", (err) => console.error("[ui-dev] watch error:", err.message));
  return watcher;
}

function issueLoginUrl() {
  const res = runBin(["ui", "-H", LAB_HOME, "--no-open"]);
  if (res.status !== 0) return null;
  const match = /[0-9a-f]{64}/.exec(res.stdout || "");
  return match ? match[0] : null;
}

const server = http.createServer((req, res) => {
  // Enforce loopback Host allowlist before serving dev routes or proxying to Reach Core
  // (prevents DNS-rebinding bypass of reach-core's admin Host check).
  if (!isAllowedDevHost(req.headers.host)) {
    res.writeHead(403, { "content-type": "application/json; charset=utf-8", ...SECURITY_HEADERS });
    res.end(JSON.stringify({ error: "Unexpected preview host" }));
    return;
  }

  let url;
  try {
    url = new URL(req.url || "/", `http://127.0.0.1:${DEV_PORT}`);
  } catch {
    res.writeHead(400, { "content-type": "text/plain; charset=utf-8", ...SECURITY_HEADERS });
    res.end("Malformed request URL");
    return;
  }

  if (url.pathname === "/__live.js") {
    res.writeHead(200, {
      "content-type": "text/javascript; charset=utf-8",
      "content-length": Buffer.byteLength(LIVE_CLIENT),
      ...SECURITY_HEADERS,
    });
    res.end(LIVE_CLIENT);
    return;
  }

  if (url.pathname === "/__events") {
    if (!isSameOriginBrowserRequest(req.headers)) {
      res.writeHead(403, { "content-type": "text/plain; charset=utf-8", ...SECURITY_HEADERS });
      res.end("Cross-origin event stream forbidden.");
      return;
    }
    res.writeHead(200, {
      ...SECURITY_HEADERS,
      "content-type": "text/event-stream; charset=utf-8",
      "cache-control": "no-store",
      connection: "keep-alive",
      "x-accel-buffering": "no",
    });
    res.write(": connected\n\n");
    sseClients.add(res);
    req.on("close", () => sseClients.delete(res));
    res.on("error", () => sseClients.delete(res));
    return;
  }

  if (url.pathname === "/__login" || url.pathname === "/__fresh-login") {
    if (req.method !== "GET") {
      res.writeHead(405, { "content-type": "text/plain; charset=utf-8", ...SECURITY_HEADERS });
      res.end("Method Not Allowed");
      return;
    }
    if (!isSameOriginBrowserRequest(req.headers)) {
      res.writeHead(403, { "content-type": "text/plain; charset=utf-8", ...SECURITY_HEADERS });
      res.end("Cross-site ticket issuance is forbidden.");
      return;
    }
    const ticket = issueLoginUrl();
    if (!ticket) {
      res.writeHead(500, { "content-type": "text/plain; charset=utf-8", ...SECURITY_HEADERS });
      res.end("Failed to issue a reach ui ticket. Check the preview backend.");
      return;
    }
    res.writeHead(302, { location: `/#ticket=${ticket}`, ...SECURITY_HEADERS });
    res.end();
    return;
  }

  if (req.method === "GET" || req.method === "HEAD") {
    const target = resolveStatic(url.pathname);
    if (target) {
      try {
        let body = fs.readFileSync(target.file);
        if (target.html) {
          const html = body.toString("utf8").replace("</body>", '<script defer src="/__live.js"></script>\n</body>');
          body = Buffer.from(html, "utf8");
        }
        res.writeHead(200, {
          "content-type": target.type,
          "content-length": body.length,
          ...SECURITY_HEADERS,
        });
        res.end(req.method === "HEAD" ? undefined : body);
      } catch {
        res.writeHead(500, { "content-type": "text/plain; charset=utf-8", ...SECURITY_HEADERS });
        res.end("Static asset read failed");
      }
      return;
    }
  }

  const headers = rewriteProxyHeaders(req.headers);

  const upstream = http.request(
    { host: "127.0.0.1", port: BACKEND_PORT, method: req.method, path: req.url, headers },
    (upRes) => {
      upRes.on("error", (err) => {
        if (!res.writableEnded) res.destroy(err);
      });
      const outHeaders = rewriteProxyResponseHeaders(upRes.headers);
      res.writeHead(upRes.statusCode || 502, outHeaders);
      upRes.pipe(res);
    },
  );
  upstream.on("error", (err) => {
    if (!res.headersSent) {
      res.writeHead(502, { "content-type": "application/json; charset=utf-8", ...SECURITY_HEADERS });
      res.end(JSON.stringify({ error: "Preview backend unavailable" }));
    } else if (!res.writableEnded) {
      res.destroy(err);
    }
  });
  req.on("error", (err) => {
    upstream.destroy(err);
  });
  req.pipe(upstream);
});

let backendChild = null;
let watcher = null;
let heartbeat = null;

async function shutdown(code = 0) {
  try { watcher?.close(); } catch {}
  try { if (heartbeat) clearInterval(heartbeat); } catch {}
  for (const client of sseClients) { try { client.end(); } catch {} }
  sseClients.clear();
  await new Promise((resolve) => server.close(resolve));
  if (backendChild) {
    try {
      if (process.platform === "win32") {
        spawn("taskkill", ["/pid", String(backendChild.pid), "/T", "/F"], { stdio: "ignore", windowsHide: true });
      } else {
        backendChild.kill();
      }
    } catch {}
  }
  process.exit(code);
}

async function main() {
  ensureLabWeb();
  ensureLabBinary();
  ensureHome();
  backendChild = await ensureBackend();
  watcher = watchLab();
  await new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(DEV_PORT, "127.0.0.1", resolve);
  });
  heartbeat = setInterval(() => {
    for (const client of sseClients) {
      try { client.write(": ping\n\n"); } catch { sseClients.delete(client); }
    }
  }, 20000);
  const loginUrl = `http://127.0.0.1:${DEV_PORT}/__login`;
  console.log(`[ui-dev] backend  ${UPSTREAM_ORIGIN} (temp home: ${path.relative(ROOT, LAB_HOME)})`);
  console.log(`[ui-dev] lab web  ${path.relative(ROOT, LAB_WEB)}`);
  console.log(`[ui-dev] preview  http://127.0.0.1:${DEV_PORT}/`);
  console.log(`[ui-dev] login    ${loginUrl}  (auto-issues a fresh ticket)`);
  if (args.has("--open")) {
    try {
      const openSpec = buildBrowserOpenCommand(loginUrl);
      spawn(openSpec.cmd, openSpec.args, {
        stdio: "ignore",
        windowsHide: true,
        detached: true,
      }).unref();
    } catch (err) {
      console.error("[ui-dev] could not open browser:", err.message);
    }
  }
}

const isEntrypoint = Boolean(process.argv[1] && path.resolve(process.argv[1]) === SELF_FILE);
if (isEntrypoint) {
  process.on("SIGINT", () => void shutdown(0));
  process.on("SIGTERM", () => void shutdown(0));

  main().catch((err) => {
    console.error(`[ui-dev] ${err.message}`);
    void shutdown(1);
  });
}
