// Native ESM application entrypoint: auth, 5-tab router, polling, and action orchestration.
import { apiRequest, loadStoredSession, loginWithTicket, logoutSession, saveStoredSession, triggerCoreRestartAndWait } from "./api.js";
import { $, closeDialog, showToast } from "./dom.js";
import { TABS, initTheme, parseTabFromHash, store, toggleTheme } from "./state.js";
import { renderConnectTab } from "./tab_connect.js";
import { bindCredentialDialogs, openMcpTemplateDialog, renderCredentialsTab } from "./tab_credentials.js";
import { renderOverviewTab } from "./tab_overview.js";
import { renderRuntimeTab } from "./tab_runtime.js";
import { renderSettingsTab } from "./tab_settings.js";

function updateRestartBanner() {
  const banner = $("restart-banner");
  const detail = $("restart-banner-detail");
  if (!banner) return;
  banner.hidden = !store.restartPending;
  if (detail && store.restartPending) {
    const fields = store.restartChangedFields.join(", ");
    detail.textContent = fields ? `已变更字段：${fields}` : "配置已更新，重启后生效。";
  }
}

function updateTabBadges() {
  const st = store.state;
  if (!st) return;
  if ($("badge-credentials")) $("badge-credentials").textContent = String((st.clients || []).filter((c) => !c.revoked).length);
  if ($("badge-connect")) {
    const eps = st.connect?.endpoints || [];
    const up = eps.filter((e) => e.state === "connected" || e.state === "listening").length;
    $("badge-connect").textContent = eps.length > 0 ? `${up}/${eps.length}` : st.connect_binary_available ? "0" : "--";
  }
  if ($("badge-runtime")) $("badge-runtime").textContent = String((st.active_tasks || 0) + (st.active_terminals || 0));
}

export function selectTab(tabName, { updateHash = true } = {}) {
  const next = TABS.includes(tabName) ? tabName : "overview";
  store.activeTab = next;
  for (const t of TABS) {
    $(`tab-btn-${t}`)?.setAttribute("aria-selected", String(t === next));
    if ($(`panel-${t}`)) $(`panel-${t}`).hidden = t !== next;
  }
  if (updateHash && globalThis.location && globalThis.location.hash !== `#${next}`) {
    try {
      globalThis.history?.replaceState?.(null, "", `#${next}`);
    } catch {
      globalThis.location.hash = `#${next}`;
    }
  }
  renderActiveTab();
  if (next === "connect" && !store.connectData) void loadConnectData();
  if (next === "runtime") void loadLogs();
  if (next === "settings") {
    if (!store.configData) void loadConfigData();
    void loadMetrics();
  }
}

function showLocked(msg) {
  if ($("locked")) $("locked").hidden = false;
  if ($("workspace")) $("workspace").hidden = true;
  if ($("logout")) $("logout").hidden = true;
  if (msg && $("login-message")) $("login-message").textContent = msg;
}

function showWorkspace() {
  if ($("locked")) $("locked").hidden = true;
  if ($("workspace")) $("workspace").hidden = false;
  if ($("logout")) $("logout").hidden = false;
}

export async function loadState({ fromPoll = false, fetchFn = globalThis.fetch } = {}) {
  const epoch = store.authEpoch;
  try {
    const data = await apiRequest("/api/state", {}, fetchFn);
    if (epoch !== store.authEpoch) return;
    store.state = data;
    showWorkspace();
    updateTabBadges();
    updateRestartBanner();
    renderActiveTab({ fromPoll });
  } catch (err) {
    if (epoch !== store.authEpoch) return;
    if (err.status === 401) {
      store.authEpoch += 1;
      saveStoredSession("");
      store.csrf = "";
      showLocked("登录已过期，请在本机重新运行 reach ui 获取新链接。");
    } else if (!fromPoll) {
      showToast(err.message || "加载运行状态失败");
    }
  }
}

async function loadConfigData() {
  try {
    store.configData = await apiRequest("/api/config");
    if (store.activeTab === "settings") renderActiveTab();
  } catch (err) {
    showToast(err.message || "读取 config.json 失败");
  }
}

async function loadConnectData() {
  try {
    store.connectData = await apiRequest("/api/connect/config");
    if (store.activeTab === "connect" || store.activeTab === "overview") renderActiveTab();
  } catch (err) {
    showToast(err.message || "读取 connect 状态失败");
  }
}

async function loadMetrics() {
  try {
    store.metrics = await apiRequest("/api/metrics");
    if (store.activeTab === "settings") renderActiveTab();
  } catch (err) {
    showToast(err.message || "读取指标失败");
  }
}

async function loadLogs() {
  const { target, lines, q } = store.logs;
  const params = new URLSearchParams({ lines: String(lines || 200) });
  if (q && q.trim()) params.set("q", q.trim());
  try {
    const res = await apiRequest(`/api/logs/${encodeURIComponent(target)}?${params.toString()}`);
    store.logs.entries = Array.isArray(res.lines) ? res.lines : [];
    if (store.activeTab === "runtime") renderActiveTab();
  } catch (err) {
    showToast(err.message || "读取日志失败");
  }
}

export async function handleCoreRestart({ maxAttempts = 25, delayMs = 600, fetchFn = globalThis.fetch } = {}) {
  try {
    await triggerCoreRestartAndWait({ onProgress: (msg) => showToast(msg), maxAttempts, delayMs }, fetchFn);
    store.authEpoch += 1;
    saveStoredSession("");
    store.csrf = "";
    store.state = null;
    updateRestartBanner();
    showLocked("Reach Core 已重启上线。原内存会话已失效，请在本机重新运行 reach ui 或通过系统托盘打开控制中心。");
  } catch (err) {
    showToast(err.message || "重启失败");
  }
}

async function postAndReload(url, okMsg, alsoConnect = false) {
  try {
    const res = await apiRequest(url, { method: "POST", body: {} });
    if (okMsg) showToast(okMsg);
    await (alsoConnect ? Promise.all([loadState(), loadConnectData()]) : loadState());
    return res;
  } catch (err) {
    showToast(err.message || "操作失败");
    return null;
  }
}

const actions = {
  onRefresh: () => loadState(),
  onRestartCore: () => handleCoreRestart(),
  onConnectAction: (action) => postAndReload(`/api/connect/${action}`, `reach-connect ${action} 已执行`, true),
  onSaveConnectConfig: async (cfg) => {
    await apiRequest("/api/connect/config", { method: "PUT", body: cfg });
    await Promise.all([loadState(), loadConnectData()]);
  },
  onKeygen: (body) => apiRequest("/api/connect/keygen", { method: "POST", body }),
  onIssue: async (payload) => {
    const res = await apiRequest("/api/credentials", { method: "POST", body: payload });
    await loadState();
    return res;
  },
  onRotate: async (id) => {
    const res = await postAndReload(`/api/credentials/${encodeURIComponent(id)}/rotate`, "密钥已轮换");
    if (res?.token) {
      openMcpTemplateDialog({ token: res.token, mode: res.mode || "auto", surface: res.surface || "auto", isFresh: true });
    }
  },
  onRevoke: (id) => postAndReload(`/api/credentials/${encodeURIComponent(id)}/revoke`, "密钥已吊销"),
  onUpdatePolicy: async (id, payload) => {
    await apiRequest(`/api/credentials/${encodeURIComponent(id)}/roots`, { method: "PUT", body: payload });
    await loadState();
  },
  onCancelTask: (id) => postAndReload(`/api/tasks/${encodeURIComponent(id)}/cancel`, "已取消任务"),
  onCloseTerminal: (id) => postAndReload(`/api/terminals/${encodeURIComponent(id)}/close`, "已关闭终端"),
  onLoadLogs: () => loadLogs(),
  onReloadConfig: () => loadConfigData(),
  onSaveConfig: async (cfg) => {
    const res = await apiRequest("/api/config", { method: "PUT", body: cfg });
    if (res.restart_required) {
      store.restartPending = true;
      store.restartChangedFields = Array.isArray(res.changed_fields) ? res.changed_fields : [];
      updateRestartBanner();
    }
    await loadConfigData();
    return res;
  },
  onRefreshMetrics: () => loadMetrics(),
  onResetMetrics: async () => {
    try {
      const res = await apiRequest("/api/metrics/reset", { method: "POST", body: {} });
      store.metrics = res.metrics || null;
      renderActiveTab();
      showToast("指标已重置");
    } catch (err) {
      showToast(err.message || "重置指标失败");
    }
  },
};

function renderActiveTab(opts = {}) {
  if (store.activeTab === "overview") renderOverviewTab(actions, opts);
  else if (store.activeTab === "credentials") renderCredentialsTab(actions, opts);
  else if (store.activeTab === "connect") renderConnectTab(actions, opts);
  else if (store.activeTab === "runtime") renderRuntimeTab(actions, opts);
  else if (store.activeTab === "settings") renderSettingsTab(actions, opts);
}

export async function bootstrap() {
  initTheme();
  $("theme-toggle")?.addEventListener("click", () => toggleTheme());
  $("logout")?.addEventListener("click", async () => {
    await logoutSession();
    showLocked("已退出登录。如需重新进入，请在本机运行 reach ui。");
  });
  $("banner-restart-btn")?.addEventListener("click", () => void handleCoreRestart());
  $("banner-dismiss-btn")?.addEventListener("click", () => {
    store.restartPending = false;
    updateRestartBanner();
  });
  for (const t of TABS) $(`tab-btn-${t}`)?.addEventListener("click", () => selectTab(t));
  for (const btn of globalThis.document?.querySelectorAll?.("[data-close-dialog]") || []) {
    btn.addEventListener("click", () => closeDialog(btn.getAttribute("data-close-dialog")));
  }
  bindCredentialDialogs(actions);

  const hash = globalThis.location?.hash || "";
  if (hash.startsWith("#ticket=")) {
    const ticket = hash.slice("#ticket=".length).trim();
    try {
      globalThis.history?.replaceState?.(null, "", "#overview");
      await loginWithTicket(ticket);
    } catch (err) {
      showLocked(err.message || "登录链接已失效，请重新运行 reach ui。");
      return;
    }
  } else {
    loadStoredSession();
  }
  if (!store.session) return showLocked();

  selectTab(parseTabFromHash(globalThis.location?.hash), { updateHash: false });
  await loadState();
  globalThis.addEventListener?.("hashchange", () => selectTab(parseTabFromHash(globalThis.location?.hash), { updateHash: false }));
  store.pollTimer = setInterval(() => {
    if (store.session && !store.restarting) void loadState({ fromPoll: true });
  }, 5000);
}

if (typeof globalThis.document !== "undefined" && !globalThis.__REACH_TEST_MODE__) {
  if (globalThis.document.readyState === "loading") globalThis.document.addEventListener("DOMContentLoaded", () => void bootstrap());
  else void bootstrap();
}
