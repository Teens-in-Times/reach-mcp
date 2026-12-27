// Authenticated Admin API client with session/CSRF headers and restart health polling.
import { SESSION_KEY, clearClientSession, store } from "./state.js";

export function loadStoredSession(storage = globalThis.sessionStorage) {
  try {
    store.session = storage?.getItem?.(SESSION_KEY) || "";
  } catch {
    store.session = "";
  }
  return store.session;
}

export function saveStoredSession(token, storage = globalThis.sessionStorage) {
  store.session = token || "";
  try {
    if (store.session) storage?.setItem?.(SESSION_KEY, store.session);
    else storage?.removeItem?.(SESSION_KEY);
  } catch {
    // Ignore restricted storage errors.
  }
}

export async function apiRequest(path, options = {}, fetchFn = globalThis.fetch) {
  const method = String(options.method || "GET").toUpperCase();
  const headers = {};
  if (store.session) headers["X-Reach-Session"] = store.session;
  const isWrite = method !== "GET" && method !== "HEAD";
  if (isWrite) {
    headers["Content-Type"] = "application/json";
    if (store.csrf && path !== "/api/login") {
      headers["X-Reach-CSRF"] = store.csrf;
    }
  }
  const init = {
    method,
    credentials: "same-origin",
    headers,
  };
  if (isWrite) {
    init.body = JSON.stringify(options.body ?? {});
  }
  const res = await fetchFn(path, init);
  let data = {};
  try {
    data = await res.json();
  } catch {
    data = {};
  }
  if (!res.ok) {
    const err = new Error(data.error || `HTTP ${res.status}`);
    err.status = res.status;
    err.data = data;
    throw err;
  }
  if (data && typeof data.csrf === "string" && data.csrf) {
    store.csrf = data.csrf;
  }
  return data;
}

export async function loginWithTicket(ticket, fetchFn = globalThis.fetch) {
  const data = await apiRequest(
    "/api/login",
    { method: "POST", body: { ticket } },
    fetchFn,
  );
  store.authEpoch += 1;
  saveStoredSession(data.session || "");
  store.csrf = data.csrf || "";
  return data;
}

export async function logoutSession(fetchFn = globalThis.fetch) {
  store.authEpoch += 1;
  try {
    await apiRequest("/api/logout", { method: "POST", body: {} }, fetchFn);
  } finally {
    clearClientSession(globalThis.sessionStorage, { bumpEpoch: false });
  }
}

async function waitForHealthOnline(
  { maxAttempts = 25, delayMs = 600, timeoutMessage = "等待服务恢复在线超时，请检查本机进程状态" } = {},
  fetchFn = globalThis.fetch,
) {
  for (let i = 0; i < maxAttempts; i += 1) {
    await new Promise((r) => setTimeout(r, delayMs));
    try {
      const res = await fetchFn("/health", { credentials: "same-origin" });
      if (res.ok) {
        let health = {};
        try {
          health = await res.json();
        } catch {
          health = {};
        }
        return health;
      }
    } catch {
      // Expected while Core restarts or swaps binaries.
    }
  }
  throw new Error(timeoutMessage);
}

export async function triggerCoreRestartAndWait(
  { onProgress, maxAttempts = 25, delayMs = 600 } = {},
  fetchFn = globalThis.fetch,
) {
  store.restarting = true;
  if (onProgress) onProgress("正在发送重启指令...");
  try {
    await apiRequest("/api/service/restart", { method: "POST", body: {} }, fetchFn);
  } catch (err) {
    store.restarting = false;
    throw err;
  }
  if (onProgress) onProgress("正在等待 Reach Core 重新上线...");

  try {
    await waitForHealthOnline(
      { maxAttempts, delayMs, timeoutMessage: "等待服务重启超时，请检查本机进程状态" },
      fetchFn,
    );
    store.restartPending = false;
    store.restartChangedFields = [];
    if (onProgress) onProgress("Reach Core 已恢复在线");
    return true;
  } finally {
    store.restarting = false;
  }
}

export async function triggerCoreUpgradeAndWait(
  payload = { core_only: true },
  { onProgress, maxAttempts = 60, delayMs = 1000 } = {},
  fetchFn = globalThis.fetch,
) {
  store.upgrading = true;
  if (onProgress) onProgress("正在下载、校验并预检目标版本（Core 仍保持在线）...");
  let accepted;
  try {
    accepted = await apiRequest("/api/service/upgrade", { method: "POST", body: payload }, fetchFn);
  } catch (err) {
    store.upgrading = false;
    throw err;
  }
  if (onProgress) onProgress("已切换至独立升级进程，正在等待新版 Reach Core 上线...");
  try {
    const health = await waitForHealthOnline(
      { maxAttempts, delayMs, timeoutMessage: "等待版本升级完成超时，请查看 upgrade-status.json 或本机日志" },
      fetchFn,
    );
    if (onProgress) onProgress("新版 Reach Core 已上线");
    return { accepted, health };
  } finally {
    store.upgrading = false;
  }
}

export async function triggerCoreRollbackAndWait(
  payload = { core_only: true },
  { onProgress, maxAttempts = 40, delayMs = 800 } = {},
  fetchFn = globalThis.fetch,
) {
  store.upgrading = true;
  if (onProgress) onProgress("正在触发版本回滚...");
  let accepted;
  try {
    accepted = await apiRequest("/api/service/rollback", { method: "POST", body: payload }, fetchFn);
  } catch (err) {
    store.upgrading = false;
    throw err;
  }
  if (onProgress) onProgress("已切换至独立回滚进程，正在等待 Reach Core 恢复...");
  try {
    const health = await waitForHealthOnline(
      { maxAttempts, delayMs, timeoutMessage: "等待版本回滚超时，请检查本机进程状态" },
      fetchFn,
    );
    if (onProgress) onProgress("Reach Core 已完成回滚并上线");
    return { accepted, health };
  } finally {
    store.upgrading = false;
  }
}
