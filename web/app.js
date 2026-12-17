'use strict';

const $ = id => document.getElementById(id);

const SESSION_STORAGE_KEY = 'reach_session';
const CSRF_STORAGE_KEY = 'reach_csrf';

let session = '';
let csrf = '';
let snapshot = null;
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

function locked(message) {
  for (const dialog of document.querySelectorAll('dialog')) {
    if (dialog.open) {
      try {
        dialog.close();
      } catch {
        dialog.open = false;
      }
    }
  }
  $('workspace').hidden = true;
  $('locked').hidden = false;
  $('logout').hidden = true;
  saveStoredAuth('', '');
  if (message) $('login-message').textContent = message;
}

async function api(path, body) {
  const options = {
    credentials: 'same-origin',
    mode: 'same-origin',
    redirect: 'error',
    headers: {},
  };
  if (session) {
    options.headers['X-Reach-Session'] = session;
  }
  if (body !== undefined) {
    options.method = 'POST';
    options.headers['Content-Type'] = 'application/json';
    if (csrf) {
      options.headers['X-Reach-CSRF'] = csrf;
    }
    options.body = JSON.stringify(body);
  }
  const response = await fetch(path, options);
  const text = await response.text();
  let data = {};
  if (text) {
    try {
      data = JSON.parse(text);
    } catch {
      data = { error: text };
    }
  }
  if (!response.ok) {
    if (response.status === 401) locked(data.error);
    throw new Error(data.error || '请求失败');
  }
  return data;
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
  $('confirm-dialog').showModal();
  $('confirm-accept').onclick = async () => {
    const btn = $('confirm-accept');
    btn.disabled = true;
    try {
      await action();
      $('confirm-dialog').close();
      await refresh();
    } catch (err) {
      toast(err.message);
    } finally {
      btn.disabled = false;
    }
  };
}

function showSecret(data) {
  currentSecret = data.token;
  $('connection-config').value = JSON.stringify(data.config, null, 2);
  $('secret-dialog').showModal();
}

function renderDiagnostics(s) {
  const box = $('diagnostics');
  box.replaceChildren();
  const pills = [];
  if (s.available_shells?.length) {
    pills.push(`Shell: ${s.available_shells.join(' / ')}`);
  }
  if (s.terminal_backend) {
    const mode = s.terminal_backend.alternate_screen ? '全屏 TUI' : '基础';
    pills.push(`PTY: ${s.terminal_backend.implementation} (${mode})`);
  }
  if (typeof s.active_cells === 'number') {
    pills.push(`V8 单元: ${s.active_cells}`);
  }
  if (s.ledger) {
    pills.push(
      `账本: 任务 ${s.ledger.tasks}/${s.ledger.tasks_limit} · 终端 ${s.ledger.terminals}/${s.ledger.terminals_limit}`
    );
  }
  for (const label of pills) {
    box.append(node('span', 'diag-pill', label));
  }
}

function renderClients(s, now) {
  const container = $('clients');
  container.replaceChildren();
  const sorted = [...s.clients].sort(
    (a, b) => Number(a.revoked) - Number(b.revoked) || b.created_at - a.created_at
  );
  if (!sorted.length) {
    container.append(node('div', 'empty', '还没有客户端。添加一把钥匙，让 agent 连接本机。'));
    return;
  }

  for (const c of sorted) {
    const expired = c.expires_at && c.expires_at <= now;
    const row = node('div', 'client');
    row.append(node('div', 'client-icon', '↗'));

    const info = node('div');
    info.append(node('div', 'client-title', c.label));
    const expiry = c.expires_at
      ? new Intl.DateTimeFormat('zh-CN', {
          month: 'numeric',
          day: 'numeric',
          year: 'numeric',
        }).format(new Date(c.expires_at * 1000))
      : '不限期';
    const stateLabel = c.revoked ? '已撤销' : expired ? '已过期' : `${expiry} 到期`;
    info.append(
      node('div', 'client-detail', `${c.id.slice(0, 8)} · ${c.principal} · ${stateLabel}`)
    );

    const roots = c.roots?.length ? c.roots : [s.default_cwd];
    const rootsBox = node('div', 'roots-list');
    for (const r of roots) {
      rootsBox.append(node('span', 'root-chip', r));
    }
    info.append(rootsBox);
    row.append(info);

    const tags = node('div', 'tags');
    const hasExec = c.scopes.includes('exec') || c.scopes.includes('*');
    const hasTerm = c.scopes.includes('terminal') || c.scopes.includes('*');
    const accessLabel =
      hasExec && hasTerm
        ? '全权限+终端'
        : hasExec
          ? '完整执行'
          : hasTerm
            ? '仅终端'
            : c.scopes.includes('write')
              ? '项目读写'
              : '项目只读';
    const profileLabel =
      c.profile === 'code'
        ? 'Code Mode'
        : c.profile === 'code_only'
          ? '纯 Code Mode'
          : '原生';
    tags.append(
      node('span', `tag${hasExec || hasTerm ? ' exec' : ''}`, accessLabel),
      node('span', `tag${c.profile !== 'native' ? ' balanced' : ''}`, profileLabel)
    );
    if (c.revoked) {
      tags.append(node('span', 'tag revoked', '已撤销'));
    }
    row.append(tags);

    const actions = node('div', 'row-actions');
    for (const [action, label] of [
      ['roots', '目录'],
      ['rotate', '轮换'],
      ['revoke', '撤销'],
    ]) {
      const btn = node('button', action, label);
      btn.type = 'button';
      btn.dataset.action = action;
      btn.dataset.id = c.id;
      btn.disabled = c.revoked;
      actions.append(btn);
    }
    row.append(actions);
    container.append(row);
  }
}

function renderTerminals(s) {
  const container = $('terminals');
  container.replaceChildren();
  const list = s.terminals || [];
  if (!list.length) {
    container.append(node('div', 'empty', '持久终端会话会出现在这里。'));
    return;
  }

  for (const t of list) {
    const row = node('div', 'task');
    row.append(node('span', 'task-tool', `${t.program} ${t.rows}x${t.cols}`));

    const place = node('div');
    const owner = s.clients.find(c => c.principal === t.owner);
    place.append(
      node('div', 'task-place', t.cwd),
      node('div', 'task-owner', `${owner?.label || t.owner} · ${t.terminal_id.slice(0, 8)}`)
    );

    const active = ['starting', 'running', 'closing'].includes(t.state);
    row.append(
      place,
      node('span', `status ${active ? 'running' : t.state}`, termStateText[t.state] || t.state)
    );

    const btn = node('button', 'stop', active ? '关闭' : '');
    btn.type = 'button';
    btn.disabled = !active;
    btn.dataset.action = 'close-terminal';
    btn.dataset.id = t.terminal_id;
    row.append(btn);
    container.append(row);
  }
}

function renderTasks(s) {
  const container = $('tasks');
  container.replaceChildren();
  if (!s.tasks.length) {
    container.append(
      node('div', 'empty', '任务会出现在这里。客户端断开不会中止已提交的任务。')
    );
    return;
  }

  for (const t of s.tasks) {
    const row = node('div', 'task');
    row.append(node('span', 'task-tool', t.tool));

    const place = node('div');
    const owner = s.clients.find(c => c.principal === t.owner);
    place.append(
      node('div', 'task-place', t.cwd),
      node('div', 'task-owner', owner?.label || t.owner)
    );
    row.append(place, node('span', `status ${t.status}`, statusText[t.status] || t.status));

    const canStop = t.status === 'queued' || (t.status === 'running' && t.tool === 'Shell');
    const btn = node('button', 'stop', canStop ? '停止' : '');
    btn.type = 'button';
    btn.disabled = !canStop;
    btn.dataset.action = 'stop';
    btn.dataset.id = t.task_id;
    row.append(btn);
    container.append(row);
  }
}

function render(s) {
  snapshot = s;
  if (s.csrf) {
    saveStoredAuth(session, s.csrf);
  }
  $('locked').hidden = true;
  $('workspace').hidden = false;
  $('logout').hidden = false;

  const osLabel = s.os === 'windows' ? 'Windows' : s.os;
  const shellLabel = s.shell ? ` · Shell ${s.shell}` : '';
  $('runtime').textContent = `${osLabel}${shellLabel} · 默认目录 ${s.default_cwd}`;
  renderDiagnostics(s);

  $('endpoint').textContent = s.local_mcp;
  if (s.ssh_mcp) {
    const ts = s.tunnel
      ? `${tunnelStateText[s.tunnel.state] || s.tunnel.state}${
          s.tunnel.last_error ? ` (${s.tunnel.last_error})` : ''
        }`
      : 'SSH';
    $('relay').textContent = `${ts} · ${s.ssh_mcp}`;
  } else {
    $('relay').textContent = '直接连接本机';
  }

  $('version').textContent = `Reach ${s.version}`;
  $('task-count').textContent = s.active_tasks;
  $('terminal-count').textContent = s.active_terminals ?? 0;

  const now = Date.now() / 1000;
  const liveKeys = s.clients.filter(c => !c.revoked && (!c.expires_at || c.expires_at > now));
  $('key-count').textContent = liveKeys.length;

  renderClients(s, now);
  renderTerminals(s);
  renderTasks(s);
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    render(await api('/api/state'));
  } catch (err) {
    if (session) toast(err.message);
  } finally {
    refreshing = false;
  }
}

function bindEvents() {
  for (const btn of document.querySelectorAll('[data-close]')) {
    btn.addEventListener('click', () => $(btn.dataset.close).close());
  }

  $('secret-dialog').addEventListener('close', () => {
    currentSecret = '';
    $('connection-config').value = '';
  });

  $('confirm-cancel').onclick = () => $('confirm-dialog').close();

  $('new-client').onclick = () => {
    const form = $('client-form');
    form.reset();
    form.elements.roots.value = snapshot.default_cwd;
    form.elements.target.value = snapshot.ssh_mcp ? 'remote' : 'local';
    $('target-label').hidden = !snapshot.ssh_mcp;
    $('create-dialog').showModal();
  };

  $('client-form').onsubmit = async event => {
    event.preventDefault();
    const form = event.currentTarget;
    const access = form.elements.access.value;
    const scopes =
      access === 'full'
        ? ['read', 'write', 'exec', 'terminal', 'tasks']
        : access === 'exec'
          ? ['read', 'write', 'exec', 'tasks']
          : access === 'write'
            ? ['read', 'write', 'tasks']
            : ['read'];
    const button = $('issue-button');
    button.disabled = true;
    try {
      const payload = {
        label: form.elements.label.value,
        scopes,
        profile: form.elements.profile.value,
        roots: form.elements.roots.value
          .split(/\r?\n/)
          .map(x => x.trim())
          .filter(Boolean),
        ttl_hours: Number(form.elements.days.value) * 24,
        remote: form.elements.target.value === 'remote',
      };
      const principal = form.elements.principal?.value.trim();
      if (principal) payload.principal = principal;
      const data = await api('/api/credentials', payload);
      $('create-dialog').close();
      showSecret(data);
      await refresh();
    } catch (err) {
      toast(err.message);
    } finally {
      button.disabled = false;
    }
  };

  $('roots-form').onsubmit = async event => {
    event.preventDefault();
    const button = $('roots-save');
    button.disabled = true;
    try {
      const roots = event.currentTarget.elements.roots.value
        .split(/\r?\n/)
        .map(x => x.trim())
        .filter(Boolean);
      await api(`/api/credentials/${encodeURIComponent(editingRootsId)}/roots`, { roots });
      $('roots-dialog').close();
      toast('工作目录已热更新');
      await refresh();
    } catch (err) {
      toast(err.message);
    } finally {
      button.disabled = false;
    }
  };

  $('clients').addEventListener('click', event => {
    const btn = event.target.closest('button[data-action]');
    if (!btn || btn.disabled) return;
    const client = snapshot.clients.find(c => c.id === btn.dataset.id);
    if (!client) return;
    if (btn.dataset.action === 'roots') {
      editingRootsId = client.id;
      $('roots-title').textContent = `更新「${client.label}」的工作目录`;
      $('roots-form').elements.roots.value = (
        client.roots?.length ? client.roots : [snapshot.default_cwd]
      ).join('\n');
      $('roots-dialog').showModal();
    } else if (btn.dataset.action === 'revoke') {
      ask(
        `撤销「${client.label}」？`,
        '该钥匙将立即无法提交新调用。已经运行的任务不会自动取消，其他客户端不受影响。',
        () => api(`/api/credentials/${encodeURIComponent(client.id)}/revoke`, {})
      );
    } else {
      ask(
        `轮换「${client.label}」的钥匙？`,
        '保留原来的任务归属和权限，立即撤销旧钥匙。生成后请更新 agent 的连接配置。',
        async () =>
          showSecret(
            await api(`/api/credentials/${encodeURIComponent(client.id)}/rotate`, {
              remote: !!snapshot.ssh_mcp,
            })
          )
      );
    }
  });

  $('terminals').addEventListener('click', event => {
    const btn = event.target.closest('button[data-action="close-terminal"]');
    if (btn && !btn.disabled) {
      ask(
        '关闭这个终端？',
        '将终止该 PTY 及其全部子进程树，终端会话不可恢复。',
        () => api(`/api/terminals/${encodeURIComponent(btn.dataset.id)}/close`, {})
      );
    }
  });

  $('tasks').addEventListener('click', event => {
    const btn = event.target.closest('button[data-action="stop"]');
    if (btn && !btn.disabled) {
      ask(
        '停止这个任务？',
        '将终止该命令及其子进程。其他任务和 SSH 连接保持运行。',
        () => api(`/api/tasks/${encodeURIComponent(btn.dataset.id)}/cancel`, {})
      );
    }
  });

  $('copy-config').onclick = () => copy($('connection-config').value);
  $('copy-secret').onclick = () => copy(currentSecret);
  $('copy-endpoint').onclick = () => copy(snapshot.local_mcp);
  $('logout').onclick = async () => {
    try {
      await api('/api/logout', {});
      locked('已退出。重新进入请在本机运行 reach ui。');
    } catch (err) {
      toast(err.message);
    }
  };
}

initTheme();
loadStoredAuth();
bindEvents();

(async () => {
  const ticket = new URLSearchParams(location.hash.slice(1)).get('ticket');
  if (location.hash) {
    history.replaceState(null, '', location.pathname);
  }
  if (ticket) {
    try {
      const data = await api('/api/login', { ticket });
      saveStoredAuth(data.session, data.csrf);
    } catch (err) {
      locked(err.message);
      return;
    }
  }
  await refresh();
})();

setInterval(() => {
  if (session && csrf && !document.hidden) refresh();
}, 5000);
