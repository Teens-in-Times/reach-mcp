// Native ESM entrypoint: auth, sidebar 5-tab router, polling, keyboard shortcuts, and action orchestration.
import { apiRequest, loadStoredSession, loginWithTicket, logoutSession, triggerCoreRestartAndWait, triggerCoreRollbackAndWait, triggerCoreUpgradeAndWait } from "./api.js";
import { $, closeDialog, copyText, showToast } from "./dom.js";
import { icon } from "./icons.js";
import { TABS, TAB_META, clearClientSession, formatClockTime, getEffectiveTheme, initTheme, isEndpointOnline, parseTabFromHash, store, toggleTheme } from "./state.js";
import { renderConnectTab } from "./tab_connect.js";
import { bindCredentialDialogs, openMcpTemplateDialog, renderCredentialsTab } from "./tab_credentials.js";
import { renderOverviewTab } from "./tab_overview.js";
import { renderRuntimeTab } from "./tab_runtime.js";
import { renderSettingsTab } from "./tab_settings.js";

const DIALOG_IDS = ["issue-dialog", "token-dialog", "policy-dialog", "endpoint-dialog", "confirm-dialog"];

function syncChromeIcons() {
  const btn = $("theme-toggle");
  if (btn) {
    const dark = getEffectiveTheme() === "dark";
    btn.replaceChildren(icon(dark ? "sun" : "moon", "ico"));
    btn.title = dark ? "切换到浅色主题" : "切换到深色主题";
  }
  $("topbar-refresh")?.replaceChildren?.(icon("refresh", "ico"));
}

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

function updateChromeMetadata() {
  const st = store.state;
  if (!st) return;
  if ($("badge-credentials")) $("badge-credentials").textContent = String((st.clients || []).filter((c) => !c.revoked).length);
  if ($("badge-connect")) {
    const eps = st.connect?.endpoints || [];
    const up = eps.filter(isEndpointOnline).length;
    $("badge-connect").textContent = eps.length > 0 ? `${up}/${eps.length}` : st.connect_binary_available ? "0" : "--";
  }
  if ($("badge-runtime")) $("badge-runtime").textContent = String((st.active_tasks || 0) + (st.active_terminals || 0));
  if ($("sidebar-version") && st.version) $("sidebar-version").textContent = `v${st.version} · 本机控制面`;
  if ($("sidebar-host-label")) $("sidebar-host-label").textContent = st.host_label || st.os || "本机节点";
  if (store.lastSyncAt) {
    const ts = formatClockTime(store.lastSyncAt);
    if ($("sidebar-sync-text")) $("sidebar-sync-text").textContent = `同步于 ${ts}`;
    if ($("topbar-live-text")) $("topbar-live-text").textContent = `在线 · ${ts}`;
  }
}

export function selectTab(tabName, { updateHash = true } = {}) {
  const next = TABS.includes(tabName) ? tabName : "overview";
  store.activeTab = next;
  for (const t of TABS) {
    $(`tab-btn-${t}`)?.setAttribute("aria-selected", String(t === next));
    if ($(`panel-${t}`)) $(`panel-${t}`).hidden = t !== next;
  }
  const meta = TAB_META[next];
  if (meta) {
    if ($("topbar-title")) $("topbar-title").textContent = meta.title;
    if ($("topbar-subtitle")) $("topbar-subtitle").textContent = meta.subtitle;
  }
  if (updateHash && globalThis.location && globalThis.location.hash !== `#${next}`) {
    try { globalThis.history?.replaceState?.(null, "", `#${next}`); } catch { globalThis.location.hash = `#${next}`; }
  }
  renderActiveTab();
  if (next === "connect" && !store.connectData) void loadConnectData();
  if (next === "runtime") { void loadLogs(); void loadRecentChanges(); }
  if (next === "settings") {
    if (!store.configData) void loadConfigData();
    void loadMetrics();
  }
}

function setWorkspaceVisible(visible, lockedMsg = "") {
  if ($("locked")) $("locked").hidden = visible;
  if ($("workspace")) $("workspace").hidden = !visible;
  if ($("logout")) $("logout").hidden = !visible;
  if (!visible) {
    for (const id of DIALOG_IDS) closeDialog(id);
    $("token-dialog-body")?.replaceChildren?.();
    if (lockedMsg && $("login-message")) $("login-message").textContent = lockedMsg;
  }
}

function handleAuthError(err, fallbackMsg, silent = false) {
  if (err?.status === 401) {
    clearClientSession();
    setWorkspaceVisible(false, "登录已过期，请在本机重新运行 reach ui 获取新链接。");
  } else if (!silent) showToast(err?.message || fallbackMsg, "err");
}

let stateSeq = 0, configSeq = 0, connectSeq = 0, metricsSeq = 0;

export async function loadState({ fromPoll = false, fetchFn = globalThis.fetch } = {}) {
  const epoch = store.authEpoch, seq = ++stateSeq;
  try {
    const data = await apiRequest("/api/state", {}, fetchFn);
    if (epoch !== store.authEpoch || seq !== stateSeq) return;
    store.state = data;
    store.lastSyncAt = Date.now();
    setWorkspaceVisible(true);
    updateChromeMetadata();
    updateRestartBanner();
    renderActiveTab({ fromPoll });
    if (fromPoll && store.activeTab === "runtime") {
      if (store.logs.autoFollow) void loadLogs({ silent: true, fromPoll: true });
      void loadRecentChanges();
    }
    if (fromPoll && store.activeTab === "settings") void loadMetrics({ silent: true, fromPoll: true });
  } catch (err) {
    if (epoch === store.authEpoch && seq === stateSeq) handleAuthError(err, "加载运行状态失败", fromPoll);
  }
}

async function loadConfigData({ force = false } = {}) {
  const epoch = store.authEpoch, seq = ++configSeq;
  try { const data = await apiRequest("/api/config"); if (epoch === store.authEpoch && seq === configSeq) { store.configData = data; if (store.activeTab === "settings") renderActiveTab({ force }); } }
  catch (err) { if (epoch === store.authEpoch && seq === configSeq) handleAuthError(err, "读取 config.json 失败"); }
}

async function loadConnectData() {
  const epoch = store.authEpoch, seq = ++connectSeq;
  try { const data = await apiRequest("/api/connect/config"); if (epoch === store.authEpoch && seq === connectSeq) { store.connectData = data; if (store.activeTab === "connect" || store.activeTab === "overview") renderActiveTab(); } }
  catch (err) { if (epoch === store.authEpoch && seq === connectSeq) handleAuthError(err, "读取 connect 状态失败"); }
}

async function loadMetrics({ silent = false, fromPoll = false } = {}) {
  const epoch = store.authEpoch, seq = ++metricsSeq;
  try { const data = await apiRequest("/api/metrics"); if (epoch === store.authEpoch && seq === metricsSeq) { store.metrics = data; if (store.activeTab === "settings") renderActiveTab({ fromPoll }); } }
  catch (err) { if (epoch === store.authEpoch && seq === metricsSeq) handleAuthError(err, "读取指标失败", silent); }
}

let logsSeq = 0;
async function loadLogs({ silent = false, fromPoll = false } = {}) {
  const epoch = store.authEpoch, seq = ++logsSeq;
  const { target, lines, q } = store.logs;
  const params = new URLSearchParams({ lines: String(lines || 200) });
  if (q && q.trim()) params.set("q", q.trim());
  try {
    const res = await apiRequest(`/api/logs/${encodeURIComponent(target)}?${params.toString()}`);
    if (epoch !== store.authEpoch || seq !== logsSeq) return;
    store.logs.entries = Array.isArray(res.lines) ? res.lines : [];
    if (store.activeTab === "runtime") renderActiveTab({ fromPoll });
  } catch (err) { if (epoch === store.authEpoch && seq === logsSeq) handleAuthError(err, "读取日志失败", silent); }
}

let recentSeq = 0;
async function loadRecentChanges() {
  const epoch = store.authEpoch, seq = ++recentSeq;
  try {
    const res = await apiRequest("/api/journal/recent");
    if (epoch !== store.authEpoch || seq !== recentSeq) return;
    store.recentChanges = Array.isArray(res.groups) ? res.groups : [];
    if (store.activeTab === "runtime") renderActiveTab({ fromPoll: true });
  } catch { /* ignore transient poll errors */ }
}

function refreshCurrentView() {
  void loadState();
  if (store.activeTab === "connect") void loadConnectData();
  if (store.activeTab === "runtime") { void loadLogs(); void loadRecentChanges(); }
  if (store.activeTab === "settings") void loadMetrics();
}

export async function handleCoreRestart({ maxAttempts = 25, delayMs = 600, fetchFn = globalThis.fetch } = {}) {
  try {
    await triggerCoreRestartAndWait({ onProgress: (msg) => showToast(msg), maxAttempts, delayMs }, fetchFn);
    clearClientSession();
    updateRestartBanner();
    setWorkspaceVisible(false, "Reach Core 已重启上线。原内存会话已失效，请在本机重新运行 reach ui 或通过系统托盘打开控制中心。");
  } catch (err) { showToast(err.message || "重启失败", "err"); }
}

export async function handleCoreUpgrade(payload = { core_only: true }, { maxAttempts = 60, delayMs = 1000, fetchFn = globalThis.fetch } = {}) {
  try {
    const res = await triggerCoreUpgradeAndWait(payload, { onProgress: (msg) => showToast(msg), maxAttempts, delayMs }, fetchFn);
    const ver = res.nextVersion ? ` v${res.nextVersion}` : "";
    clearClientSession();
    updateRestartBanner();
    let msg;
    if (res.likelyRolledBack) {
      msg = `Reach Core 已重启上线，但版本仍为${ver}（目标 v${res.targetVersion}），可能已触发自动回滚。请重新运行 reach ui 登录后在设置页或 state/upgrade-status.json 查看详情。`;
    } else if (res.unchangedVersion) {
      msg = `Reach Core 已重启上线，当前版本仍为${ver}（可能是同版本重装或已自动回滚）。请重新运行 reach ui 登录查看升级状态。`;
    } else {
      msg = `Reach Core 已升级至${ver}并上线。原内存会话已失效，请在本机重新运行 reach ui 或通过系统托盘打开控制中心。`;
    }
    setWorkspaceVisible(false, msg);
    return true;
  } catch (err) {
    showToast(err.message || "版本升级失败", "err");
    void loadState({ fromPoll: true });
    return false;
  }
}

export async function handleCoreRollback(payload = { core_only: true }, { maxAttempts = 40, delayMs = 800, fetchFn = globalThis.fetch } = {}) {
  try {
    const { health } = await triggerCoreRollbackAndWait(payload, { onProgress: (msg) => showToast(msg), maxAttempts, delayMs }, fetchFn);
    const ver = health?.version ? ` v${health.version}` : "";
    clearClientSession();
    updateRestartBanner();
    setWorkspaceVisible(false, `Reach Core 已回滚至${ver}并上线。原内存会话已失效，请在本机重新运行 reach ui 或通过系统托盘打开控制中心。`);
    return true;
  } catch (err) {
    showToast(err.message || "版本回滚失败", "err");
    void loadState({ fromPoll: true });
    return false;
  }
}

async function postAndReload(url, okMsg, alsoConnect = false) {
  try {
    const res = await apiRequest(url, { method: "POST", body: {} });
    if (okMsg) showToast(okMsg, "ok");
    await (alsoConnect ? Promise.all([loadState(), loadConnectData()]) : loadState());
    return res;
  } catch (err) { showToast(err.message || "操作失败", "err"); return null; }
}

const actions = {
  onSelectTab: (tab) => selectTab(tab),
  onRefresh: () => refreshCurrentView(),
  onOpenMcpTemplate: (opts) => openMcpTemplateDialog(opts),
  onRestartCore: () => handleCoreRestart(),
  onUpgradeCore: (payload) => handleCoreUpgrade(payload),
  onRollbackCore: (payload) => handleCoreRollback(payload),
  onConnectAction: (action) => postAndReload(`/api/connect/${action}`, `reach-connect ${action} 已执行`, true),
  onSaveConnectConfig: async (cfg) => { await apiRequest("/api/connect/config", { method: "PUT", body: cfg }); await Promise.all([loadState(), loadConnectData()]); },
  onKeygen: (body) => apiRequest("/api/connect/keygen", { method: "POST", body }),
  onIssue: async (payload) => { const res = await apiRequest("/api/credentials", { method: "POST", body: payload }); await loadState(); return res; },
  onRotate: async (id) => {
    const res = await postAndReload(`/api/credentials/${encodeURIComponent(id)}/rotate`, "密钥已轮换");
    if (res?.token) openMcpTemplateDialog({ token: res.token, mode: res.mode || "auto", surface: res.surface || "auto", isFresh: true });
  },
  onRevoke: (id) => postAndReload(`/api/credentials/${encodeURIComponent(id)}/revoke`, "密钥已吊销"),
  onUpdatePolicy: async (id, payload) => { await apiRequest(`/api/credentials/${encodeURIComponent(id)}/roots`, { method: "PUT", body: payload }); await loadState(); },
  onCancelTask: (id) => postAndReload(`/api/tasks/${encodeURIComponent(id)}/cancel`, "已取消任务"),
  onCloseTerminal: (id) => postAndReload(`/api/terminals/${encodeURIComponent(id)}/close`, "已关闭终端"),
  onRollbackChanges: async (payload) => {
    if (store.rollbackInFlight) return;
    const epoch = store.authEpoch;
    store.rollbackInFlight = true;
    if (store.activeTab === "runtime") renderActiveTab({ fromPoll: true });
    try {
      const res = await apiRequest("/api/journal/rollback", { method: "POST", body: payload });
      if (epoch !== store.authEpoch) return;
      showToast(`已回退 ${(res.restored_files || []).length} 个文件`, "ok");
      await Promise.all([loadState(), loadRecentChanges()]);
    } catch (err) { if (epoch === store.authEpoch) showToast(err.message || "回退失败", "err"); }
    finally { if (epoch === store.authEpoch) { store.rollbackInFlight = false; if (store.activeTab === "runtime") renderActiveTab({ fromPoll: true }); } }
  },
  onLoadLogs: (opts) => loadLogs(opts),
  onReloadConfig: () => loadConfigData({ force: true }),
  onSaveConfig: async (cfg) => {
    const res = await apiRequest("/api/config", { method: "PUT", body: cfg });
    if (res.restart_required) { store.restartPending = true; store.restartChangedFields = Array.isArray(res.changed_fields) ? res.changed_fields : []; updateRestartBanner(); }
    await loadConfigData({ force: true });
    return res;
  },
  onRefreshMetrics: () => loadMetrics(),
  onResetMetrics: async () => {
    try { metricsSeq += 1; const res = await apiRequest("/api/metrics/reset", { method: "POST", body: {} }); store.metrics = res.metrics || null; renderActiveTab({ fromPoll: true }); showToast("指标已重置", "ok"); }
    catch (err) { showToast(err.message || "重置指标失败", "err"); }
  },
};

function renderActiveTab(opts = {}) {
  ({ overview: renderOverviewTab, credentials: renderCredentialsTab, connect: renderConnectTab, runtime: renderRuntimeTab, settings: renderSettingsTab })[store.activeTab]?.(actions, opts);
}

function bindGlobalShortcuts() {
  globalThis.addEventListener?.("keydown", (e) => {
    if (!store.session) return;
    const tag = String(e.target?.tagName || "").toUpperCase();
    const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.target?.isContentEditable;
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "s" && store.activeTab === "settings") {
      e.preventDefault();
      $("config-form")?.requestSubmit?.();
      return;
    }
    if (typing || e.ctrlKey || e.metaKey || e.altKey || DIALOG_IDS.some((id) => $(id)?.open)) return;
    const idx = Number(e.key) - 1;
    if (idx >= 0 && idx < TABS.length) { e.preventDefault(); selectTab(TABS[idx]); }
    else if (e.key === "/") {
      const target = store.activeTab === "credentials" ? $("cred-search-input") : store.activeTab === "runtime" ? $("log-filter-input") : null;
      if (target) { e.preventDefault(); target.focus(); }
    } else if (e.key.toLowerCase() === "r") { e.preventDefault(); refreshCurrentView(); }
  });
}

export async function bootstrap() {
  initTheme();
  syncChromeIcons();
  $("theme-toggle")?.addEventListener("click", () => { toggleTheme(); syncChromeIcons(); });
  $("topbar-refresh")?.addEventListener("click", () => refreshCurrentView());
  $("locked-copy-cmd")?.addEventListener("click", () => void copyText("reach ui", "已复制登录命令 reach ui"));
  $("logout")?.addEventListener("click", async () => {
    try { await logoutSession(); }
    catch { /* ignore transient logout errors; session is already cleared */ }
    finally { setWorkspaceVisible(false, "已退出登录。如需重新进入，请在本机运行 reach ui。"); }
  });
  $("banner-restart-btn")?.addEventListener("click", () => void handleCoreRestart());
  $("banner-dismiss-btn")?.addEventListener("click", () => { store.restartPending = false; updateRestartBanner(); });
  for (const t of TABS) $(`tab-btn-${t}`)?.addEventListener("click", () => selectTab(t));
  for (const btn of globalThis.document?.querySelectorAll?.("[data-close-dialog]") || []) {
    btn.addEventListener("click", () => closeDialog(btn.getAttribute("data-close-dialog")));
  }
  $("token-dialog")?.addEventListener?.("close", () => $("token-dialog-body")?.replaceChildren?.());
  bindCredentialDialogs(actions);
  bindGlobalShortcuts();

  const hash = globalThis.location?.hash || "";
  if (hash.startsWith("#ticket=")) {
    try {
      globalThis.history?.replaceState?.(null, "", "#overview");
      await loginWithTicket(hash.slice("#ticket=".length).trim());
    } catch (err) { return setWorkspaceVisible(false, err.message || "登录链接已失效，请重新运行 reach ui。"); }
  } else loadStoredSession();
  if (!store.session) return setWorkspaceVisible(false);

  selectTab(parseTabFromHash(globalThis.location?.hash), { updateHash: false });
  await loadState();
  globalThis.addEventListener?.("hashchange", () => selectTab(parseTabFromHash(globalThis.location?.hash), { updateHash: false }));
  store.pollTimer = setInterval(() => { if (store.session && !store.restarting && !store.upgrading) void loadState({ fromPoll: true }); }, 5000);
}

if (typeof globalThis.document !== "undefined" && !globalThis.__REACH_TEST_MODE__) {
  if (globalThis.document.readyState === "loading") globalThis.document.addEventListener("DOMContentLoaded", () => void bootstrap());
  else void bootstrap();
}
