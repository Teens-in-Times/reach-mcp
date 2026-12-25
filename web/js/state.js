// Shared application state, tab routing, theme, and pure formatters.

export const TABS = ["overview", "credentials", "connect", "runtime", "settings"];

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
  metrics: null,
  logs: { target: "core", lines: 200, q: "", entries: [] },
  restartPending: false,
  restartChangedFields: [],
  restarting: false,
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
  return SCOPE_PRESETS[key]?.label || "自定义";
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
  if (!Number.isFinite(n) || n <= 0) return "永久";
  const d = new Date(n * 1000);
  const pad = (v) => String(v).padStart(2, "0");
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

export function parseLines(raw) {
  return String(raw || "")
    .split(/\r?\n/)
    .map((s) => s.trim())
    .filter(Boolean);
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
  const cur = doc.documentElement.getAttribute("data-theme");
  const next = cur === "dark" ? "light" : "dark";
  doc.documentElement.setAttribute("data-theme", next);
  try {
    storage?.setItem?.("reach_theme", next);
  } catch {
    // Ignore storage errors in restricted contexts.
  }
  return next;
}
