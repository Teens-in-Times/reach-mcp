// Native ESM entrypoint: auth, Slate-Carbon workbench shell, 5-tab router, polling, i18n, shortcuts, and actions.
import { apiRequest, checkLatestRelease, loadStoredSession, loginWithTicket, logoutSession, triggerCoreRestartAndWait, triggerCoreRollbackAndWait, triggerCoreUpgradeAndWait } from "./api.js";
import { formatCompactCount } from "./charts.js";
import { $, closeDialog, copyText, downloadText, el, showToast } from "./dom.js";
import { applyStaticI18n, getLocale, initLocale, setLocale, t } from "./i18n.js";
import { icon } from "./icons.js";
import { TABS, TAB_META, clearClientSession, formatClockTime, getEffectiveTheme, initTheme, isEndpointOnline, parseTabFromHash, store, toggleTheme } from "./state.js";
import { rerenderOpenEndpointModal } from "./connect_editor.js";
import { renderConnectTab } from "./tab_connect.js";
import { bindCredentialDialogs, openMcpTemplateDialog, renderCredentialsTab, rerenderOpenTokenDialog } from "./tab_credentials.js";
import { renderOverviewTab } from "./tab_overview.js";
import { renderRuntimeTab } from "./tab_runtime.js";
import { renderSettingsTab } from "./tab_settings.js";

const DIALOG_IDS = ["issue-dialog", "token-dialog", "policy-dialog", "endpoint-dialog", "confirm-dialog"];
const SIDEBAR_KEY = "reach_sidebar_collapsed";
const POST_RELOAD_NOTICE_KEY = "reach_post_reload_notice";

function savePostReloadNotice(notice, storage = globalThis.sessionStorage) {
  if (!notice) return;
  try { storage?.setItem?.(POST_RELOAD_NOTICE_KEY, JSON.stringify(notice)); }
  catch { /* ignore restricted storage */ }
}

function consumePostReloadNotice(storage = globalThis.sessionStorage) {
  try {
    const raw = storage?.getItem?.(POST_RELOAD_NOTICE_KEY);
    if (!raw) return null;
    storage?.removeItem?.(POST_RELOAD_NOTICE_KEY);
    const parsed = JSON.parse(raw);
    return parsed && typeof parsed === "object" ? parsed : null;
  } catch {
    return null;
  }
}
let sideCollapsed = false;

function syncChromeIcons() {
  const dark = getEffectiveTheme() === "dark";
  const label = dark ? t("切换到浅色主题") : t("切换到深色主题");
  for (const id of ["theme-toggle", "locked-theme-toggle"]) {
    const btn = $(id);
    if (!btn) continue;
    btn.replaceChildren(icon(dark ? "sun" : "moon", "ico"));
    btn.title = label;
    btn.setAttribute?.("aria-label", label);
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
    detail.textContent = fields ? t("已变更字段：{fields}", { fields }) : t("配置已更新，重启后生效。");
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
  if ($("badge-runtime")) {
    const liveCount = (st.active_tasks || 0) + (st.active_terminals || 0);
    const evTotal = Number(store.telemetryV2?.query?.hero?.events_total || 0);
    $("badge-runtime").textContent = liveCount > 0 ? String(liveCount) : evTotal > 0 ? formatCompactCount(evTotal) : "0";
  }
  if ($("sidebar-version") && st.version) $("sidebar-version").textContent = t("v{v} · 本机控制面", { v: st.version });
  if ($("sidebar-host-label")) $("sidebar-host-label").textContent = st.host_label || st.os || t("本机节点");
  if ($("statusbar-listen")) $("statusbar-listen").textContent = `MCP ${st.listen || "--"} · Admin ${st.admin_listen || "--"}`;
  if ($("statusbar-version")) $("statusbar-version").textContent = st.version ? `v${st.version}` : "";
  if (store.lastSyncAt) {
    const ts = formatClockTime(store.lastSyncAt);
    if ($("topbar-live-text")) $("topbar-live-text").textContent = t("在线");
    if ($("statusbar-sync-text")) $("statusbar-sync-text").textContent = t("同步于 {ts}", { ts });
  }
}

function syncLocaleButtons() {
  const lang = getLocale();
  for (const id of ["lang-btn-zh", "lang-btn-en", "locked-lang-zh", "locked-lang-en"]) {
    const btn = $(id);
    if (!btn) continue;
    const active = btn.getAttribute?.("data-lang") === lang;
    btn.setAttribute?.("aria-pressed", String(Boolean(active)));
  }
  const statusLocale = $("statusbar-locale");
  if (statusLocale) statusLocale.textContent = lang === "en" ? "English" : "中文";
}

function applySidePanelState() {
  $("workspace")?.classList?.toggle?.("side-collapsed", sideCollapsed);
  $("sidebar-toggle")?.setAttribute?.("aria-expanded", String(!sideCollapsed));
}

function initSidePanelState(storage = globalThis.localStorage) {
  try {
    sideCollapsed = storage?.getItem?.(SIDEBAR_KEY) === "1";
  } catch {
    sideCollapsed = false;
  }
  applySidePanelState();
}

function toggleSidePanel() {
  sideCollapsed = !sideCollapsed;
  applySidePanelState();
  try {
    globalThis.localStorage?.setItem?.(SIDEBAR_KEY, sideCollapsed ? "1" : "0");
  } catch {
    // Ignore restricted storage errors.
  }
}

function navigateToTab(tabName) {
  selectTab(tabName);
}

function extractTicketFromInput(raw) {
  const text = String(raw || "").trim();
  if (!text) return "";
  const hashMatch = text.match(/[#?&]ticket=([^&\s]+)/i);
  if (hashMatch && hashMatch[1]) {
    try { return decodeURIComponent(hashMatch[1]).trim(); }
    catch { return hashMatch[1].trim(); }
  }
  return text;
}

function snapshotViewState() {
  const snap = { fields: [], upgrade: null, logScroll: 0, dirty: false, advOpen: false, connectRawOpen: false };
  const form = $("config-form");
  if (form?.querySelectorAll) {
    for (const field of form.querySelectorAll("input,select,textarea")) {
      if (!field.id) continue;
      snap.fields.push([field.id, field.type === "checkbox" ? Boolean(field.checked) : field.value]);
    }
  }
  snap.dirty = form?.dataset?.dirty === "1";
  snap.advOpen = Boolean($("cfg-advanced-accordion")?.open);
  const upgradeVersion = $("upgrade-version-input");
  if (upgradeVersion) snap.upgrade = { version: upgradeVersion.value, coreOnly: Boolean($("upgrade-core-only")?.checked ?? true) };
  const logViewport = $("log-viewport");
  if (logViewport) snap.logScroll = Number(logViewport.scrollTop) || 0;
  snap.connectRawOpen = Boolean($("connect-raw-details")?.open);
  return snap;
}

function restoreViewState(snap) {
  if (!snap) return;
  const form = $("config-form");
  if (form?.querySelectorAll) {
    for (const [id, value] of snap.fields) {
      const field = $(id);
      if (!field) continue;
      if (field.type === "checkbox") field.checked = Boolean(value);
      else field.value = value;
    }
  }
  if (snap.dirty && form?.dataset) form.dataset.dirty = "1";
  if (snap.advOpen && $("cfg-advanced-accordion")) $("cfg-advanced-accordion").open = true;
  if (snap.upgrade) {
    if ($("upgrade-version-input")) $("upgrade-version-input").value = snap.upgrade.version;
    if ($("upgrade-core-only")) $("upgrade-core-only").checked = snap.upgrade.coreOnly;
  }
  if (snap.connectRawOpen && $("connect-raw-details")) $("connect-raw-details").open = true;
  if ($("log-viewport")) $("log-viewport").scrollTop = snap.logScroll;
}

function updateTabHeader() {
  const meta = TAB_META[store.activeTab];
  if (!meta) return;
  if ($("topbar-title")) $("topbar-title").textContent = t(meta.title);
  if ($("topbar-subtitle")) $("topbar-subtitle").textContent = t(meta.subtitle);
}

let lockedNotice = null;

function renderLockedNotice() {
  const msgEl = $("login-message");
  if (!msgEl || !lockedNotice) return;
  msgEl.textContent = lockedNotice.raw !== undefined ? lockedNotice.raw : t(lockedNotice.key, lockedNotice.vars);
  msgEl.classList?.toggle?.("is-error", Boolean(lockedNotice.isError));
}

export function switchLocale(locale) {
  if (locale !== "en" && locale !== "zh") return;
  if (locale === getLocale()) return;
  const snap = snapshotViewState();
  setLocale(locale);
  applyStaticI18n();
  renderLockedNotice();
  updateTabHeader();
  syncLocaleButtons();
  syncChromeIcons();
  updateRestartBanner();
  updateChromeMetadata();
  if (store.session && store.state) {
    renderActiveTab({ force: true });
    restoreViewState(snap);
    rerenderOpenEndpointModal();
    rerenderOpenTokenDialog();
  }
}

function handleLocaleClick(event) {
  const btn = event?.currentTarget || event?.target?.closest?.("[data-lang]");
  const lang = btn?.getAttribute?.("data-lang");
  if (lang) switchLocale(lang);
}

export function selectTab(tabName, { updateHash = true, subView = null } = {}) {
  const mapped = tabName === "observatory" || tabName === "metrics" ? "runtime" : tabName;
  const next = TABS.includes(mapped) ? mapped : "overview";
  if (next === "runtime" && subView) {
    store.runtimeSubView = subView;
    if (subView === "diagnosis" || subView === "preferences") {
      store.telemetryV2.subView = subView;
    }
  }
  store.activeTab = next;
  for (const tab of TABS) {
    $(`tab-btn-${tab}`)?.setAttribute("aria-selected", String(tab === next));
    if ($(`panel-${tab}`)) $(`panel-${tab}`).hidden = tab !== next;
  }
  updateTabHeader();
  if (updateHash && globalThis.location && globalThis.location.hash !== `#${next}`) {
    try { globalThis.history?.replaceState?.(null, "", `#${next}`); } catch { globalThis.location.hash = `#${next}`; }
  }
  renderActiveTab();
  if (next === "connect") {
    if (!store.connectData) void loadConnectData();
    void loadGatewayStatus({ silent: true });
  }
  if (next === "overview") {
    void loadMetrics({ silent: true, fromPoll: true });
  }
  if (next === "runtime") {
    void loadMetrics({ silent: true });
    void loadLogs({ silent: true });
    void loadRecentChanges();
    void loadRuntimeCells({ silent: true, fromPoll: true });
  }
  if (next === "settings") {
    if (!store.configData) void loadConfigData();
  }
}

function setWorkspaceVisible(visible, notice = null) {
  if ($("locked")) $("locked").hidden = visible;
  if ($("workspace")) $("workspace").hidden = !visible;
  if ($("logout")) $("logout").hidden = !visible;
  if (visible) {
    lockedNotice = null;
    return;
  }
  for (const id of DIALOG_IDS) closeDialog(id);
  $("token-dialog-body")?.replaceChildren?.();
  if (notice) {
    lockedNotice = typeof notice === "string" ? { key: notice } : notice;
    renderLockedNotice();
  }
}

function handleAuthError(err, fallbackMsg, silent = false) {
  if (err?.status === 401) {
    clearClientSession();
    setWorkspaceVisible(false, { key: "登录已过期，请在本机重新运行 reach ui 获取新链接。" });
  } else if (!silent) showToast(err?.message || fallbackMsg, "err");
}

let stateSeq = 0, configSeq = 0, connectSeq = 0, gatewaySeq = 0, runtimeCellsSeq = 0, metricsSeq = 0;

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
    if (fromPoll && store.activeTab === "connect") {
      void loadGatewayStatus({ silent: true, fromPoll: true });
    }
    if (fromPoll && store.activeTab === "runtime") {
      void loadMetrics({ silent: true, fromPoll: true });
      if (store.logs.autoFollow) void loadLogs({ silent: true, fromPoll: true });
      void loadRecentChanges();
      void loadRuntimeCells({ silent: true, fromPoll: true });
    }
    if (fromPoll && store.activeTab === "overview") {
      void loadMetrics({ silent: true, fromPoll: true });
    }
  } catch (err) {
    if (epoch === store.authEpoch && seq === stateSeq) handleAuthError(err, t("加载运行状态失败"), fromPoll);
  }
}

async function loadConfigData({ force = false } = {}) {
  const epoch = store.authEpoch, seq = ++configSeq;
  try { const data = await apiRequest("/api/config"); if (epoch === store.authEpoch && seq === configSeq) { store.configData = data; if (store.activeTab === "settings") renderActiveTab({ force }); } }
  catch (err) { if (epoch === store.authEpoch && seq === configSeq) handleAuthError(err, t("读取 config.json 失败")); }
}

async function loadConnectData() {
  const epoch = store.authEpoch, seq = ++connectSeq;
  try { const data = await apiRequest("/api/connect/config"); if (epoch === store.authEpoch && seq === connectSeq) { store.connectData = data; if (store.activeTab === "connect" || store.activeTab === "overview") renderActiveTab(); } }
  catch (err) { if (epoch === store.authEpoch && seq === connectSeq) handleAuthError(err, t("读取 connect 状态失败")); }
}

async function loadGatewayStatus({ silent = false, fromPoll = false } = {}) {
  const epoch = store.authEpoch, seq = ++gatewaySeq;
  try {
    const data = await apiRequest("/api/connect/gateway/status");
    if (epoch === store.authEpoch && seq === gatewaySeq) {
      store.gatewayStatus = data;
      if (store.activeTab === "connect") renderActiveTab({ fromPoll });
    }
  } catch (err) {
    if (epoch === store.authEpoch && seq === gatewaySeq) handleAuthError(err, t("读取网关状态失败"), silent);
  }
}

async function loadRuntimeCells({ silent = false, fromPoll = false } = {}) {
  const epoch = store.authEpoch, seq = ++runtimeCellsSeq;
  try {
    const data = await apiRequest("/api/runtime/cells");
    if (epoch === store.authEpoch && seq === runtimeCellsSeq) {
      store.runtimeCells = data;
      if (store.activeTab === "runtime") renderActiveTab({ fromPoll });
    }
  } catch (err) {
    if (epoch === store.authEpoch && seq === runtimeCellsSeq) handleAuthError(err, t("读取 Cell 遥测失败"), silent);
  }
}

function buildV2QueryString() {
  const v2 = store.telemetryV2 || {};
  const qs = new URLSearchParams();
  if (v2.window) qs.set("window", v2.window);
  if (v2.version && v2.version !== "all") qs.set("version", v2.version);
  if (v2.agent && v2.agent !== "all") qs.set("agent", v2.agent);
  return qs.toString();
}

function buildV2CompareString() {
  const v2 = store.telemetryV2 || {};
  const qs = new URLSearchParams();
  if (v2.window) qs.set("window", v2.window);
  if (v2.agent && v2.agent !== "all") qs.set("agent", v2.agent);
  if (v2.verA) qs.set("ver_a", v2.verA);
  if (v2.verB) qs.set("ver_b", v2.verB);
  return qs.toString();
}

async function loadMetrics({ silent = false, fromPoll = false } = {}) {
  const epoch = store.authEpoch, seq = ++metricsSeq;
  try {
    const qStr = buildV2QueryString();
    const [m0, v2Query] = await Promise.all([
      apiRequest("/api/metrics"),
      apiRequest(qStr ? `/api/metrics/query?${qStr}` : "/api/metrics/query").catch(() => null),
    ]);
    if (epoch !== store.authEpoch || seq !== metricsSeq) return;
    if (v2Query && !store.telemetryV2.compareAutoSeeded) {
      const vers = Array.isArray(v2Query.available_versions) ? v2Query.available_versions : [];
      if (vers.length >= 2) {
        store.telemetryV2.compareEnabled = true;
        store.telemetryV2.compareAutoSeeded = true;
      }
    }
    if (store.telemetryV2.compareEnabled) {
      const cmpStr = buildV2CompareString();
      const v2Compare = await apiRequest(cmpStr ? `/api/metrics/compare?${cmpStr}` : "/api/metrics/compare").catch(() => null);
      if (epoch !== store.authEpoch || seq !== metricsSeq) return;
      store.telemetryV2.compare = v2Compare;
    }
    store.metrics = m0;
    if (v2Query) store.telemetryV2.query = v2Query;
    updateChromeMetadata();
    if (store.activeTab === "runtime" || store.activeTab === "overview") renderActiveTab({ fromPoll });
  } catch (err) {
    if (epoch === store.authEpoch && seq === metricsSeq) handleAuthError(err, t("读取指标失败"), silent);
  } finally {
    if (seq === metricsSeq) $("observatory-metrics-wrap")?.classList?.remove?.("is-loading");
  }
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
  } catch (err) { if (epoch === store.authEpoch && seq === logsSeq) handleAuthError(err, t("读取日志失败"), silent); }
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
  if (store.activeTab === "overview") void loadMetrics({ silent: true, fromPoll: true });
  if (store.activeTab === "connect") { void loadConnectData(); void loadGatewayStatus({ silent: true }); }
  if (store.activeTab === "runtime") { void loadMetrics(); void loadLogs(); void loadRecentChanges(); void loadRuntimeCells({ silent: true }); }
  if (store.activeTab === "settings") void loadConfigData({ force: true });
}

export async function handleCoreRestart({ maxAttempts = 25, delayMs = 600, fetchFn = globalThis.fetch } = {}) {
  if (store.restarting || store.upgrading) return false;
  try {
    await triggerCoreRestartAndWait({ onProgress: (msg) => showToast(msg), maxAttempts, delayMs }, fetchFn);
    clearClientSession();
    updateRestartBanner();
    setWorkspaceVisible(false, { key: "Reach Core 已重启上线。原内存会话已失效，请在本机重新运行 reach ui 或通过系统托盘打开控制中心。" });
    return true;
  } catch (err) {
    showToast(err.message || t("重启失败"), "err");
    return false;
  }
}

export async function handleCheckUpgrade({ force = false, fetchFn = globalThis.fetch } = {}) {
  if (store.upgradeCheck?.loading) return null;
  const epoch = store.authEpoch;
  store.upgradeCheck = { loading: true, data: store.upgradeCheck?.data || null, error: "" };
  if (store.activeTab === "settings") renderActiveTab({ fromPoll: true });
  try {
    const data = await checkLatestRelease({ force }, fetchFn);
    if (epoch !== store.authEpoch) return null;
    store.upgradeCheck = { loading: false, data, error: "" };
    if (store.activeTab === "settings") renderActiveTab({ fromPoll: true });
    if (data?.update_available) {
      showToast(t("发现新版本 {tag}", { tag: data.latest_tag || `v${data.latest_version}` }), "ok");
    } else if (data?.latest_tag) {
      showToast(t("当前已是最新版本 {tag}", { tag: data.latest_tag }), "ok");
    }
    return data;
  } catch (err) {
    if (epoch !== store.authEpoch) return null;
    const msg = err?.message || t("检查更新失败");
    store.upgradeCheck = { loading: false, data: store.upgradeCheck?.data || null, error: msg };
    if (store.activeTab === "settings") renderActiveTab({ fromPoll: true });
    showToast(msg, "err");
    return null;
  }
}

export async function handleCoreUpgrade(payload = { core_only: true }, { maxAttempts = 60, delayMs = 1000, fetchFn = globalThis.fetch } = {}) {
  if (store.restarting || store.upgrading) return false;
  try {
    const res = await triggerCoreUpgradeAndWait(payload, { onProgress: (msg) => showToast(msg), maxAttempts, delayMs }, fetchFn);
    const ver = res.nextVersion ? ` v${res.nextVersion}` : "";
    clearClientSession();
    updateRestartBanner();
    let notice;
    if (res.likelyRolledBack) {
      notice = { key: "Reach Core 已重启上线，但版本仍为{ver}（目标 v{target}），可能已触发自动回滚。请重新运行 reach ui 登录后在设置页或 state/upgrade-status.json 查看详情。", vars: { ver, target: res.targetVersion } };
    } else if (res.unchangedVersion) {
      notice = { key: "Reach Core 已重启上线，当前版本仍为{ver}（可能是同版本重装或已自动回滚）。请重新运行 reach ui 登录查看升级状态。", vars: { ver } };
    } else {
      notice = { key: "Reach Core 已升级至{ver}并上线。原内存会话已失效，请在本机重新运行 reach ui 或通过系统托盘打开控制中心。", vars: { ver } };
    }
    setWorkspaceVisible(false, notice);
    if (!globalThis.__REACH_TEST_MODE__ && typeof globalThis.location?.reload === "function") {
      savePostReloadNotice(notice);
      setTimeout(() => globalThis.location.reload(), 900);
    }
    return true;
  } catch (err) {
    showToast(err.message || t("版本升级失败"), "err");
    void loadState({ fromPoll: true });
    return false;
  }
}

export async function handleCoreRollback(payload = { core_only: true }, { maxAttempts = 40, delayMs = 800, fetchFn = globalThis.fetch } = {}) {
  if (store.restarting || store.upgrading) return false;
  try {
    const { health } = await triggerCoreRollbackAndWait(payload, { onProgress: (msg) => showToast(msg), maxAttempts, delayMs }, fetchFn);
    const ver = health?.version ? ` v${health.version}` : "";
    clearClientSession();
    updateRestartBanner();
    const rbNotice = { key: "Reach Core 已回滚至{ver}并上线。原内存会话已失效，请在本机重新运行 reach ui 或通过系统托盘打开控制中心。", vars: { ver } };
    setWorkspaceVisible(false, rbNotice);
    if (!globalThis.__REACH_TEST_MODE__ && typeof globalThis.location?.reload === "function") {
      savePostReloadNotice(rbNotice);
      setTimeout(() => globalThis.location.reload(), 900);
    }
    return true;
  } catch (err) {
    showToast(err.message || t("版本回滚失败"), "err");
    void loadState({ fromPoll: true });
    return false;
  }
}

async function postAndReload(url, okMsg, alsoConnect = false) {
  const epoch = store.authEpoch;
  try {
    const res = await apiRequest(url, { method: "POST", body: {} });
    if (epoch !== store.authEpoch) return null;
    if (okMsg) showToast(okMsg, "ok");
    await (alsoConnect ? Promise.all([loadState(), loadConnectData(), loadGatewayStatus({ silent: true })]) : loadState());
    return epoch === store.authEpoch ? res : null;
  } catch (err) {
    if (epoch === store.authEpoch) handleAuthError(err, t("操作失败"));
    return null;
  }
}

export const actions = {
  onSelectTab: (tab, opts) => selectTab(tab, opts),
  onRefresh: () => refreshCurrentView(),
  onOpenMcpTemplate: (opts) => openMcpTemplateDialog(opts),
  onRestartCore: () => handleCoreRestart(),
  onCheckUpgrade: (opts) => handleCheckUpgrade(opts),
  onUpgradeCore: (payload) => handleCoreUpgrade(payload),
  onRollbackCore: (payload) => handleCoreRollback(payload),
  onConnectAction: (action) => postAndReload(`/api/connect/${action}`, t("reach-connect {action} 已执行", { action }), true),
  onSaveConnectConfig: async (cfg) => {
    const epoch = store.authEpoch;
    const res = await apiRequest("/api/connect/config", { method: "PUT", body: cfg });
    if (epoch !== store.authEpoch) return null;
    await Promise.all([loadState(), loadConnectData(), loadGatewayStatus({ silent: true })]);
    return epoch === store.authEpoch ? res : null;
  },
  onKeygen: (body) => apiRequest("/api/connect/keygen", { method: "POST", body }),
  onIssue: async (payload) => {
    const epoch = store.authEpoch;
    const res = await apiRequest("/api/credentials", { method: "POST", body: payload });
    if (epoch !== store.authEpoch) return null;
    await loadState();
    return epoch === store.authEpoch ? res : null;
  },
  onRotate: async (id) => {
    const epoch = store.authEpoch;
    const res = await postAndReload(`/api/credentials/${encodeURIComponent(id)}/rotate`, t("密钥已轮换"));
    if (epoch !== store.authEpoch || !res?.token) return;
    openMcpTemplateDialog({ token: res.token, mode: res.mode || "auto", surface: res.surface || "auto", isFresh: true });
  },
  onRevoke: (id) => postAndReload(`/api/credentials/${encodeURIComponent(id)}/revoke`, t("密钥已吊销")),
  onUpdatePolicy: async (id, payload) => {
    const epoch = store.authEpoch;
    await apiRequest(`/api/credentials/${encodeURIComponent(id)}/roots`, { method: "PUT", body: payload });
    if (epoch !== store.authEpoch) return;
    await loadState();
  },
  onCancelTask: (id) => postAndReload(`/api/tasks/${encodeURIComponent(id)}/cancel`, t("已取消任务")),
  onCloseTerminal: (id) => postAndReload(`/api/terminals/${encodeURIComponent(id)}/close`, t("已关闭终端")),
  onRollbackChanges: async (payload) => {
    if (store.rollbackInFlight) return;
    const epoch = store.authEpoch;
    store.rollbackInFlight = true;
    if (store.activeTab === "runtime") renderActiveTab({ fromPoll: true });
    try {
      const res = await apiRequest("/api/journal/rollback", { method: "POST", body: payload });
      if (epoch !== store.authEpoch) return;
      showToast(t("已回退 {n} 个文件", { n: (res.restored_files || []).length }), "ok");
      await Promise.all([loadState(), loadRecentChanges()]);
    } catch (err) { if (epoch === store.authEpoch) handleAuthError(err, t("回退失败")); }
    finally { if (epoch === store.authEpoch) { store.rollbackInFlight = false; if (store.activeTab === "runtime") renderActiveTab({ fromPoll: true }); } }
  },
  onLoadLogs: (opts) => loadLogs(opts),
  onReloadConfig: () => loadConfigData({ force: true }),
  onSaveConfig: async (cfg) => {
    const epoch = store.authEpoch;
    const res = await apiRequest("/api/config", { method: "PUT", body: cfg });
    if (epoch !== store.authEpoch) return null;
    if (res.restart_required) { store.restartPending = true; store.restartChangedFields = Array.isArray(res.changed_fields) ? res.changed_fields : []; updateRestartBanner(); }
    await loadConfigData({ force: true });
    return epoch === store.authEpoch ? res : null;
  },
  onRefreshMetrics: () => loadMetrics(),
  onExportMetrics: async () => {
    const epoch = store.authEpoch;
    try {
      const qStr = buildV2QueryString();
      const data = await apiRequest(qStr ? `/api/metrics/export?${qStr}` : "/api/metrics/export");
      if (epoch !== store.authEpoch) return;
      const stamp = new Date().toISOString().slice(0, 10);
      downloadText(`reach-telemetry-v2-${stamp}.json`, JSON.stringify(data, null, 2));
    } catch (err) {
      if (epoch === store.authEpoch) handleAuthError(err, t("导出遥测 JSON 失败"));
    }
  },
  onResetMetrics: async () => {
    const epoch = store.authEpoch;
    try {
      metricsSeq += 1;
      const res = await apiRequest("/api/metrics/reset", { method: "POST", body: {} });
      if (epoch !== store.authEpoch) return;
      store.metrics = res.metrics || null;
      store.telemetryV2.query = null;
      store.telemetryV2.compare = null;
      store.telemetryV2.version = "all";
      store.telemetryV2.verA = "";
      store.telemetryV2.verB = "";
      store.telemetryV2.compareEnabled = false;
      store.telemetryV2.compareAutoSeeded = false;
      await loadMetrics({ silent: true, fromPoll: true });
      renderActiveTab({ fromPoll: true });
      showToast(t("指标已重置"), "ok");
    } catch (err) {
      if (epoch === store.authEpoch) handleAuthError(err, t("重置指标失败"));
    }
  },
};

function renderActiveTab(opts = {}) {
  ({
    overview: renderOverviewTab,
    credentials: renderCredentialsTab,
    connect: renderConnectTab,
    runtime: renderRuntimeTab,
    settings: renderSettingsTab,
  })[store.activeTab]?.(actions, opts);
}

function bindGlobalShortcuts() {
  globalThis.addEventListener?.("keydown", (e) => {
    if (!store.session) return;
    const key = String(e.key || "").toLowerCase();
    if ((e.ctrlKey || e.metaKey) && key === "b") {
      e.preventDefault();
      toggleSidePanel();
      return;
    }
    const tag = String(e.target?.tagName || "").toUpperCase();
    const typing = tag === "INPUT" || tag === "TEXTAREA" || tag === "SELECT" || e.target?.isContentEditable;
    if ((e.ctrlKey || e.metaKey) && key === "s" && store.activeTab === "settings") {
      e.preventDefault();
      $("config-form")?.requestSubmit?.();
      return;
    }
    if (typing || e.ctrlKey || e.metaKey || e.altKey || DIALOG_IDS.some((id) => $(id)?.open)) return;
    const idx = Number(e.key) - 1;
    if (idx >= 0 && idx < TABS.length) { e.preventDefault(); void navigateToTab(TABS[idx]); }
    else if (e.key === "/") {
      const target = store.activeTab === "credentials" ? $("cred-search-input") : store.activeTab === "runtime" ? $("log-filter-input") : null;
      if (target) { e.preventDefault(); target.focus(); }
    } else if (key === "r") { e.preventDefault(); refreshCurrentView(); }
  });
}

async function hydrateLockedVersion() {
  const chip = $("locked-version");
  if (!chip || typeof globalThis.fetch !== "function") return;
  try {
    const res = await globalThis.fetch("/health", { credentials: "same-origin" });
    if (!res?.ok) return;
    const health = await res.json();
    const version = String(health?.version || "").replace(/^v/, "");
    if (version) chip.textContent = `v${version}`;
  } catch {
    // Keep the static fallback label when /health is unreachable.
  }
}

export async function bootstrap() {
  initTheme();
  initLocale();
  applyStaticI18n();
  syncChromeIcons();
  initSidePanelState();
  syncLocaleButtons();
  void hydrateLockedVersion();
  const ensurePolling = () => {
    if (!store.pollTimer) {
      store.pollTimer = setInterval(() => { if (store.session && !store.restarting && !store.upgrading) void loadState({ fromPoll: true }); }, 5000);
    }
  };
  $("theme-toggle")?.addEventListener("click", () => { toggleTheme(); syncChromeIcons(); });
  $("locked-theme-toggle")?.addEventListener("click", () => { toggleTheme(); syncChromeIcons(); });
  $("topbar-refresh")?.addEventListener("click", () => refreshCurrentView());
  $("sidebar-toggle")?.addEventListener("click", () => toggleSidePanel());
  $("statusbar-locale")?.addEventListener("click", () => switchLocale(getLocale() === "en" ? "zh" : "en"));
  for (const btn of globalThis.document?.querySelectorAll?.("[data-lang]") || []) {
    btn.addEventListener("click", (e) => handleLocaleClick({ currentTarget: btn, target: e?.target }));
  }
  $("locked-copy-cmd")?.addEventListener("click", () => void copyText("reach ui", t("已复制登录命令 reach ui")));
  $("locked-ticket-form")?.addEventListener("submit", async (e) => {
    e.preventDefault();
    const input = $("locked-ticket-input");
    const btn = $("locked-unlock-btn");
    const ticket = extractTicketFromInput(input?.value);
    if (!ticket) {
      lockedNotice = { key: "请输入有效的登录票据或包含 #ticket= 的链接。", isError: true };
      renderLockedNotice();
      input?.focus?.();
      return;
    }
    if (btn) btn.disabled = true;
    lockedNotice = { key: "正在验证票据...", isError: false };
    renderLockedNotice();
    try {
      await loginWithTicket(ticket);
      if (input) input.value = "";
      setWorkspaceVisible(true);
      selectTab(parseTabFromHash(globalThis.location?.hash), { updateHash: false });
      await loadState();
      ensurePolling();
    } catch (err) {
      lockedNotice = err?.message ? { raw: err.message, isError: true } : { key: "解锁失败，请确认票据未过期后重试。", isError: true };
      renderLockedNotice();
    } finally {
      if (btn) btn.disabled = false;
    }
  });
  $("logout")?.addEventListener("click", async () => {
    try { await logoutSession(); }
    catch { /* ignore transient logout errors; session is already cleared */ }
    finally { setWorkspaceVisible(false, { key: "已退出登录。如需重新进入，请在本机运行 reach ui。" }); }
  });
  $("banner-restart-btn")?.addEventListener("click", () => void handleCoreRestart());
  $("banner-dismiss-btn")?.addEventListener("click", () => { store.restartPending = false; updateRestartBanner(); });
  for (const tab of TABS) $(`tab-btn-${tab}`)?.addEventListener("click", () => void navigateToTab(tab));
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
    } catch (err) {
      return setWorkspaceVisible(false, err?.message ? { raw: err.message, isError: true } : { key: "登录链接已失效，请重新运行 reach ui。", isError: true });
    }
  } else loadStoredSession();
  globalThis.addEventListener?.("hashchange", () => { if (store.session) selectTab(parseTabFromHash(globalThis.location?.hash), { updateHash: false }); });
  if (!store.session) return setWorkspaceVisible(false, consumePostReloadNotice());

  selectTab(parseTabFromHash(globalThis.location?.hash), { updateHash: false });
  await loadState();
  ensurePolling();
}

if (typeof globalThis.document !== "undefined" && !globalThis.__REACH_TEST_MODE__) {
  if (globalThis.document.readyState === "loading") globalThis.document.addEventListener("DOMContentLoaded", () => void bootstrap());
  else void bootstrap();
}
