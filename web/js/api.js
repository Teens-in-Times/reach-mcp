// Authenticated Admin API client with session/CSRF headers and restart health polling.
import { store } from "./state.js";

const SESSION_KEY = "reach_admin_session";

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
    saveStoredSession("");
    store.csrf = "";
    store.state = null;
    store.recentChanges = [];
    store.rollbackInFlight = false;
  }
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

  for (let i = 0; i < maxAttempts; i += 1) {
    await new Promise((r) => setTimeout(r, delayMs));
    try {
      const res = await fetchFn("/health", { credentials: "same-origin" });
      if (res.ok) {
        store.restarting = false;
        store.restartPending = false;
        store.restartChangedFields = [];
        if (onProgress) onProgress("Reach Core 已恢复在线");
        return true;
      }
    } catch {
      // Expected while restarting.
    }
  }
  store.restarting = false;
  throw new Error("等待服务重启超时，请检查本机进程状态");
}
