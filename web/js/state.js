// Shared application state, tab routing, theme, and pure formatters.
import { t } from "./i18n.js";

export const TABS = ["overview", "credentials", "connect", "runtime", "settings"];

export const TAB_META = {
  overview: { title: "概览", subtitle: "Reach Core 与隧道实时拓扑总览" },
  credentials: { title: "客户端密钥", subtitle: "签发、轮换与目录/模式权限策略管理" },
  connect: { title: "连接器隧道", subtitle: "reach-connect 端点状态、配置与密钥生成" },
  runtime: { title: "运行与日志", subtitle: "持久终端、活跃任务与多源实时日志查看" },
  settings: { title: "配置与指标", subtitle: "Core 配置、原生遥测图表与 AI 友好度诊断" },
};

export const SCOPE_PRESETS = {
  full: { label: "全权限 (*)", scopes: ["*"] },
  write: { label: "仅读写", scopes: ["read", "write"] },
  read: { label: "纯只读", scopes: ["read"] },
};

export const TTL_PRESETS = [
  { seconds: 900, label: "15 分钟" },
  { seconds: 3600, label: "1 小时" },
  { seconds: 86400, label: "24 小时" },
  { seconds: 2592000, label: "30 天" },
  { seconds: 7776000, label: "90 天" },
  { seconds: 31536000, label: "365 天" },
];

export const store = {
  session: "",
  csrf: "",
  authEpoch: 0,
  activeTab: "overview",
  state: null,
  configData: null,
  connectData: null,
  gatewayStatus: null,
  runtimeCells: null,
  gatewayTemplates: Object.create(null),
  connectSaveInFlight: false,
  metrics: null,
  telemetryV2: {
    query: null,
    compare: null,
    window: "30d",
    version: "all",
    agent: "all",
    compareEnabled: false,
    compareAutoSeeded: false,
    verA: "",
    verB: "",
    trendMode: "calls_err",
    subView: "diagnosis",
    paramOp: "read",
  },
  recentChanges: [],
  rollbackInFlight: false,
  logs: {
    target: "core",
    lines: 200,
    q: "",
    entries: [],
    level: "all",
    autoFollow: false,
    structuredAudit: true,
  },
  credFilter: "all",
  credQuery: "",
  chartMetric: "calls",
  keygen: {
    kind: "ed25519",
    name: "",
    san: "",
    days: "3650",
    force: false,
    lastResult: null,
  },
  lastSyncAt: 0,
  restartPending: false,
  restartChangedFields: [],
  restarting: false,
  upgrading: false,
  pollTimer: null,
};

export function parseTabFromHash(hash) {
  const raw = String(hash || "").replace(/^#/, "").trim().toLowerCase();
  if (raw.startsWith("ticket=")) return "overview";
  return TABS.includes(raw) ? raw : "overview";
}

export function classifyScopePreset(scopes) {
  const list = Array.isArray(scopes) ? scopes.map((s) => String(s).trim()) : [];
  if (list.includes("*")) return "full";
  if (list.includes("write") || list.includes("exec")) return "write";
  return "read";
}

export function scopePresetLabel(scopes) {
  const key = classifyScopePreset(scopes);
  return t(SCOPE_PRESETS[key]?.label || "自定义");
}

export function formatDurationMs(ms) {
  const n = Number(ms);
  if (!Number.isFinite(n) || n < 0) return "--";
  if (n < 1000) return `${Math.round(n)} ms`;
  const secs = Math.floor(n / 1000);
  if (secs < 60) return `${secs}s`;
  const mins = Math.floor(secs / 60);
  if (mins < 60) return `${mins}m ${secs % 60}s`;
  const hrs = Math.floor(mins / 60);
  if (hrs < 24) return `${hrs}h ${mins % 60}m`;
  return `${Math.floor(hrs / 24)}d ${hrs % 24}h`;
}

export function formatBytes(bytes) {
  const n = Number(bytes);
  if (!Number.isFinite(n) || n < 0) return "0 B";
  if (n < 1024) return `${Math.round(n)} B`;
  if (n < 1024 * 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
}

export function formatPercent(ratio) {
  const n = Number(ratio);
  if (!Number.isFinite(n)) return "--";
  return `${(n * 100).toFixed(1)}%`;
}

export function formatTimestamp(unixSecs) {
  const n = Number(unixSecs);
  if (!Number.isFinite(n) || n <= 0) return t("永久");
  const d = new Date(n * 1000);
  const pad = (v) => String(v).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function formatClockTime(tsMs) {
  const n = Number(tsMs);
  if (!Number.isFinite(n) || n <= 0) return "--:--:--";
  const d = new Date(n);
  const pad = (v) => String(v).padStart(2, "0");
  return `${pad(d.getHours())}:${pad(d.getMinutes())}:${pad(d.getSeconds())}`;
}

export function formatTerminalBackend(backend) {
  if (!backend) return "--";
  if (typeof backend === "string") return backend;
  if (typeof backend === "object") {
    return backend.implementation || backend.name || backend.kind || "--";
  }
  return String(backend);
}

export function parseLines(raw) {
  return String(raw || "")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
}

export function getEffectiveTheme(doc = globalThis.document) {
  const explicit = doc?.documentElement?.getAttribute?.("data-theme");
  if (explicit === "light" || explicit === "dark") return explicit;
  const prefersDark = Boolean(globalThis.matchMedia?.("(prefers-color-scheme: dark)")?.matches);
  return prefersDark ? "dark" : "light";
}

export function initTheme(doc = globalThis.document, storage = globalThis.localStorage) {
  if (!doc || !doc.documentElement) return;
  const saved = storage?.getItem?.("reach_theme");
  if (saved === "light" || saved === "dark") {
    doc.documentElement.setAttribute("data-theme", saved);
  }
}

export function toggleTheme(doc = globalThis.document, storage = globalThis.localStorage) {
  if (!doc || !doc.documentElement) return "light";
  const next = getEffectiveTheme(doc) === "dark" ? "light" : "dark";
  doc.documentElement.setAttribute("data-theme", next);
  try {
    storage?.setItem?.("reach_theme", next);
  } catch {
    // Ignore storage errors in restricted contexts.
  }
  return next;
}

export const SESSION_KEY = "reach_admin_session";

export function isEndpointOnline(ep) {
  return ep?.state === "connected" || ep?.state === "listening";
}

export function clearClientSession(storage = globalThis.sessionStorage, { bumpEpoch = true } = {}) {
  if (bumpEpoch) store.authEpoch += 1;
  store.session = "";
  store.csrf = "";
  store.state = null;
  store.configData = null;
  store.connectData = null;
  store.gatewayStatus = null;
  store.runtimeCells = null;
  store.gatewayTemplates = Object.create(null);
  store.connectSaveInFlight = false;
  store.metrics = null;
  store.telemetryV2.query = null;
  store.telemetryV2.compare = null;
  store.telemetryV2.window = "30d";
  store.telemetryV2.version = "all";
  store.telemetryV2.agent = "all";
  store.telemetryV2.compareEnabled = false;
  store.telemetryV2.compareAutoSeeded = false;
  store.telemetryV2.verA = "";
  store.telemetryV2.verB = "";
  store.telemetryV2.trendMode = "calls_err";
  store.telemetryV2.subView = "diagnosis";
  store.telemetryV2.paramOp = "read";
  store.recentChanges = [];
  store.rollbackInFlight = false;
  store.restartPending = false;
  store.restartChangedFields = [];
  store.restarting = false;
  store.upgrading = false;
  store.activeTab = "overview";
  store.logs.target = "core";
  store.logs.lines = 200;
  store.logs.q = "";
  store.logs.entries = [];
  store.logs.level = "all";
  store.logs.autoFollow = false;
  store.logs.structuredAudit = true;
  store.credFilter = "all";
  store.credQuery = "";
  store.chartMetric = "calls";
  store.keygen.kind = "ed25519";
  store.keygen.name = "";
  store.keygen.san = "";
  store.keygen.days = "3650";
  store.keygen.force = false;
  store.keygen.lastResult = null;
  store.lastSyncAt = 0;
  try {
    storage?.removeItem?.(SESSION_KEY);
  } catch {
    // Ignore restricted storage errors.
  }
}
