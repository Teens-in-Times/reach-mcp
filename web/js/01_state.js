'use strict';

const $ = id => document.getElementById(id);

const SESSION_STORAGE_KEY = 'reach_session';
const CSRF_STORAGE_KEY = 'reach_csrf';

let session = '';
let csrf = '';
let snapshot = null;
let metricsSnapshot = null;
let currentSecret = '';
let editingRootsId = '';
let toastTimer = null;
let refreshing = false;

function loadStoredAuth() {
  try {
    session = sessionStorage.getItem(SESSION_STORAGE_KEY) || '';
    csrf = sessionStorage.getItem(CSRF_STORAGE_KEY) || '';
  } catch {
    // Ignore restricted storage contexts.
  }
}

function saveStoredAuth(nextSession, nextCsrf) {
  session = nextSession || '';
  csrf = nextCsrf || '';
  try {
    if (session) sessionStorage.setItem(SESSION_STORAGE_KEY, session);
    else sessionStorage.removeItem(SESSION_STORAGE_KEY);
    if (csrf) sessionStorage.setItem(CSRF_STORAGE_KEY, csrf);
    else sessionStorage.removeItem(CSRF_STORAGE_KEY);
  } catch {
    // Ignore restricted storage contexts.
  }
}

const statusText = {
  queued: '排队中',
  running: '执行中',
  completed: '已完成',
  exited: '已退出',
  failed: '失败',
  cancelled: '已停止',
  timed_out: '超时',
  interrupted: '已中断',
  unknown: '待核对',
  expired: '已过期',
};

const termStateText = {
  starting: '启动中',
  running: '运行中',
  closing: '关闭中',
  exited: '已退出',
  closed: '已关闭',
  idle_expired: '闲置回收',
  interrupted: '已中断',
};

const tunnelStateText = {
  disabled: '直连本机',
  starting: 'SSH 启动中',
  connecting: 'SSH 连接中',
  connected: 'SSH 在线',
  reconnecting: 'SSH 重连中',
  stopped: 'SSH 已停止',
};

const promptModeText = {
  code: 'Code Mode',
  remote: 'Remote',
};

const toolSurfaceText = {
  split: '4-tool 拆分面',
  unified: '3-tool 统一面',
};

const pathDrafts = {
  create: { all: '', allow: '', deny: '' },
  roots: { all: '', allow: '', deny: '' },
};

const ACCESS_SCOPES = {
  yolo: ['*'],
  full: ['read', 'write', 'exec', 'terminal', 'tasks'],
  exec: ['read', 'write', 'exec', 'tasks'],
  write: ['read', 'write', 'tasks'],
  read: ['read'],
};

function formatPromptModeLabel(mode) {
  return Object.hasOwn(promptModeText, mode) ? promptModeText[mode] : mode;
}

function formatToolSurfaceLabel(surface) {
  return Object.hasOwn(toolSurfaceText, surface) ? toolSurfaceText[surface] : surface;
}

function parseRoots(value) {
  return value.split(/\r?\n/).map(x => x.trim()).filter(Boolean);
}

function effectivePathMode(client) {
  if (client?.path_mode) return client.path_mode;
  if (client?.denied_paths?.length) return 'deny';
  if (client?.roots?.length) return 'allow';
  return 'allow';
}

function formatAccessLabel(scopes) {
  if (scopes.includes('*')) return 'YOLO 全权限';
  const hasExec = scopes.includes('exec');
  const hasTerm = scopes.includes('terminal');
  if (hasExec && hasTerm) return '全权限+终端';
  if (hasExec) return '完整执行';
  if (hasTerm) return '仅终端';
  if (scopes.includes('write')) return '项目读写';
  return '项目只读';
}

function formatDurationMs(ms) {
  const value = Number(ms);
  if (!Number.isFinite(value) || value <= 0) return '0 ms';
  if (value < 1000) return `${Math.round(value)} ms`;
  if (value < 60_000) return `${(value / 1000).toFixed(1)} s`;
  if (value < 3_600_000) return `${Math.floor(value / 60_000)}m ${Math.floor((value % 60_000) / 1000)}s`;
  const h = Math.floor(value / 3_600_000);
  const m = Math.floor((value % 3_600_000) / 60_000);
  return `${h}h ${m}m`;
}

function formatPercent(ratio) {
  const value = Number(ratio);
  if (!Number.isFinite(value)) return '0.0%';
  return `${(value * 100).toFixed(1)}%`;
}

function formatBytes(bytes) {
  const value = Number(bytes);
  if (!Number.isFinite(value) || value <= 0) return '0 B';
  if (Math.round(value) < 1024) return `${Math.round(value)} B`;
  const units = ['KiB', 'MiB', 'GiB'];
  let n = value / 1024;
  let idx = 0;
  while (Math.round(n * 10) >= 10240 && idx < units.length - 1) {
    n /= 1024;
    idx += 1;
  }
  return `${n.toFixed(1)} ${units[idx]}`;
}

function formatTimestampMs(tsMs) {
  const d = new Date(Number(tsMs) || 0);
  if (Number.isNaN(d.getTime())) return '--';
  return new Intl.DateTimeFormat('zh-CN', {
    month: 'numeric',
    day: 'numeric',
    hour: '2-digit',
    minute: '2-digit',
    second: '2-digit',
    hour12: false,
  }).format(d);
}

function node(tag, className, text) {
  const el = document.createElement(tag);
  if (className) el.className = className;
  if (text !== undefined) el.textContent = text;
  return el;
}

function toast(text) {
  const el = $('toast');
  el.textContent = text;
  el.hidden = false;
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    el.hidden = true;
  }, 3500);
}

function setDialogError(id, message) {
  const el = $(id);
  if (!el) return;
  if (message) {
    el.textContent = message;
    el.hidden = false;
  } else {
    el.textContent = '';
    el.hidden = true;
  }
}

async function withButtonLock(button, fn, errorId = '') {
  if (errorId) setDialogError(errorId, '');
  button.disabled = true;
  try {
    await fn();
  } catch (err) {
    if (errorId) setDialogError(errorId, err.message);
    else toast(err.message);
  } finally {
    button.disabled = false;
  }
}

function initTheme() {
  const root = document.documentElement;
  const toggle = $('theme-toggle');
  if (!toggle) return;
  try {
    const saved = localStorage.getItem('reach_theme');
    if (saved === 'light' || saved === 'dark') {
      root.dataset.theme = saved;
    }
  } catch {
    // Ignore restricted storage contexts (e.g. headless DOM tests).
  }
  toggle.addEventListener('click', () => {
    const prefersDark =
      typeof window.matchMedia === 'function' &&
      window.matchMedia('(prefers-color-scheme: dark)').matches;
    const current = root.dataset.theme || (prefersDark ? 'dark' : 'light');
    const next = current === 'dark' ? 'light' : 'dark';
    root.dataset.theme = next;
    try {
      localStorage.setItem('reach_theme', next);
    } catch {
      // Ignore restricted storage contexts.
    }
  });
}

async function copy(text) {
  try {
    await navigator.clipboard.writeText(text);
    toast('已复制');
  } catch {
    toast('浏览器未允许复制，请选中文本手动复制');
  }
}

function ask(title, text, action) {
  $('confirm-title').textContent = title;
  $('confirm-body').textContent = text;
  setDialogError('confirm-error', '');
  $('confirm-dialog').showModal();
  $('confirm-accept').onclick = () =>
    withButtonLock(
      $('confirm-accept'),
      async () => {
        await action();
        $('confirm-dialog').close();
        await refresh();
      },
      'confirm-error'
    );
}

function showSecret(data) {
  currentSecret = data.token;
  $('connection-config').value = JSON.stringify(data.config, null, 2);
  $('secret-dialog').showModal();
}
