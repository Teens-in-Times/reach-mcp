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

const promptModeText = {
  code: 'Code Mode',
  remote: 'Remote',
};

const toolSurfaceText = {
  split: '5-tool 拆分面',
  unified: '4-tool 统一面',
};

const pathDrafts = {
  create: { all: '', allow: '', deny: '' },
  roots: { all: '', allow: '', deny: '' },
};

function formatPromptModeLabel(mode) {
  return Object.hasOwn(promptModeText, mode) ? promptModeText[mode] : mode;
}

function formatToolSurfaceLabel(surface) {
  return Object.hasOwn(toolSurfaceText, surface) ? toolSurfaceText[surface] : surface;
}

function syncAutoPromptOption(form) {
  const autoOption = form.elements.prompt_mode?.querySelector('option[value="auto"]');
  if (autoOption) {
    if (snapshot?.effective_mode) {
      autoOption.textContent = `跟随服务端默认（当前: ${formatPromptModeLabel(snapshot.effective_mode)}）`;
    } else {
      autoOption.textContent = '跟随服务端默认';
    }
  }
  const autoSurfaceOption = form.elements.tool_surface?.querySelector('option[value="auto"]');
  if (autoSurfaceOption) {
    if (snapshot?.effective_surface) {
      autoSurfaceOption.textContent = `跟随服务端默认（当前: ${formatToolSurfaceLabel(snapshot.effective_surface)}）`;
    } else {
      autoSurfaceOption.textContent = '跟随服务端默认';
    }
  }
}

const ACCESS_SCOPES = {
  yolo: ['*'],
  full: ['read', 'write', 'exec', 'terminal', 'tasks'],
  exec: ['read', 'write', 'exec', 'tasks'],
  write: ['read', 'write', 'tasks'],
  read: ['read'],
};

function parseRoots(value) {
  return value
    .split(/\r?\n/)
    .map(x => x.trim())
    .filter(Boolean);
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

function syncPathModeUI(prefix, form, { preserveDraft = false } = {}) {
  const mode = form.elements.path_mode?.value || 'all';
  const field = $(`${prefix}-paths-field`);
  const label = $(`${prefix}-paths-label`);
  const help = $(`${prefix}-paths-help`);
  const textarea = form.elements.roots;
  if (!field || !textarea) return;
  const drafts = pathDrafts[prefix];
  const prevMode = form.dataset.activePathMode;
  if (drafts && preserveDraft && prevMode && prevMode !== mode) {
    drafts[prevMode] = textarea.value;
    textarea.value = drafts[mode] ?? '';
  }
  form.dataset.activePathMode = mode;
  if (mode === 'all') {
    field.hidden = true;
    textarea.required = false;
  } else if (mode === 'deny') {
    field.hidden = false;
    textarea.required = true;
    if (label) label.textContent = '屏蔽目录/路径（黑名单）';
    if (help) {
      help.textContent =
        '每行一个绝对路径（文件或目录）。除屏蔽路径与 Reach 自身受保护文件外，其余目录全部放行。注意：开启 exec / terminal / * 后，agent 拥有当前系统用户的完整进程执行权限；路径策略与受保护路径仅作用于工具参数与 CWD 校验，不是 OS 级沙箱隔离。';
    }
  } else {
    field.hidden = false;
    textarea.required = true;
    if (label) label.textContent = '授权目录（白名单）';
    if (help) {
      help.textContent =
        '每行一个已存在的绝对目录，优先使用服务端默认目录（若在授权范围内），否则使用首个有效授权目录，仅允许访问所列目录。';
    }
  }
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

function renderDiagnostics(s) {
  const box = $('diagnostics');
  box.replaceChildren();
  const pills = [];
  if (s.effective_mode) {
    const modeLabel = formatPromptModeLabel(s.effective_mode);
    const hostSuffix = s.host_label ? ` · ${s.host_label}` : '';
    pills.push(`提示词: ${modeLabel}${hostSuffix}`);
  }
  if (s.effective_surface) {
    pills.push(`工具面: ${formatToolSurfaceLabel(s.effective_surface)}`);
  }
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

    const pathMode = effectivePathMode(c);
    const rootsBox = node('div', 'roots-list');
    if (pathMode === 'all') {
      rootsBox.append(node('span', 'root-chip root-all', '全目录放行（保护 Reach 自身）'));
    } else if (pathMode === 'deny') {
      rootsBox.append(node('span', 'root-chip root-deny', '黑名单屏蔽'));
      for (const d of c.denied_paths || []) {
        rootsBox.append(node('span', 'root-chip root-deny', d));
      }
    } else {
      const roots = c.roots?.length ? c.roots : [s.default_cwd];
      for (const r of roots) {
        rootsBox.append(node('span', 'root-chip', r));
      }
    }
    if (c.default_cwd) {
      rootsBox.append(node('span', 'root-chip root-cwd', `默认目录: ${c.default_cwd}`));
    }
    info.append(rootsBox);
    row.append(info);

    const tags = node('div', 'tags');
    const hasExec = c.scopes.includes('exec') || c.scopes.includes('*');
    const hasTerm = c.scopes.includes('terminal') || c.scopes.includes('*');
    tags.append(
      node('span', `tag${hasExec || hasTerm ? ' exec' : ''}`, formatAccessLabel(c.scopes))
    );
    if (c.mode) {
      const modeLabel = Object.hasOwn(promptModeText, c.mode) ? `${promptModeText[c.mode]} 模式` : c.mode;
      tags.append(node('span', 'tag mode', modeLabel));
    }
    if (c.surface) {
      tags.append(node('span', 'tag mode', formatToolSurfaceLabel(c.surface)));
    }
    if (c.revoked) {
      tags.append(node('span', 'tag revoked', '已撤销'));
    }
    row.append(tags);

    const actions = node('div', 'row-actions');
    for (const [action, label] of [
      ['roots', '策略'],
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

function buildTaskRow({
  tool,
  cwd,
  ownerLabel,
  statusClass,
  statusLabel,
  action,
  id,
  canAct,
  actLabel,
}) {
  const row = node('div', 'task');
  row.append(node('span', 'task-tool', tool));

  const place = node('div');
  place.append(
    node('div', 'task-place', cwd),
    node('div', 'task-owner', ownerLabel)
  );
  row.append(place, node('span', `status ${statusClass}`, statusLabel));

  const btn = node('button', 'stop', canAct ? actLabel : '');
  btn.type = 'button';
  btn.disabled = !canAct;
  btn.dataset.action = action;
  btn.dataset.id = id;
  row.append(btn);
  return row;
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
    const owner = s.clients.find(c => c.principal === t.owner);
    const active = ['starting', 'running', 'closing'].includes(t.state);
    container.append(
      buildTaskRow({
        tool: `${t.program} ${t.rows}x${t.cols}`,
        cwd: t.cwd,
        ownerLabel: `${owner?.label || t.owner} · ${t.terminal_id.slice(0, 8)}`,
        statusClass: active ? 'running' : t.state,
        statusLabel: termStateText[t.state] || t.state,
        action: 'close-terminal',
        id: t.terminal_id,
        canAct: active,
        actLabel: '关闭',
      })
    );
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
    const owner = s.clients.find(c => c.principal === t.owner);
    const canStop = t.status === 'queued' || (t.status === 'running' && t.tool === 'Shell');
    container.append(
      buildTaskRow({
        tool: t.tool,
        cwd: t.cwd,
        ownerLabel: owner?.label || t.owner,
        statusClass: t.status,
        statusLabel: statusText[t.status] || t.status,
        action: 'stop',
        id: t.task_id,
        canAct: canStop,
        actLabel: '停止',
      })
    );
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

let metricsSnapshot = null;

function formatDurationMs(ms) {
  const value = Number(ms) || 0;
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

function makeKpiCard(label, value, sub) {
  const card = node('div', 'metrics-kpi-card');
  card.append(node('span', 'meta-label', label));
  card.append(node('strong', '', String(value)));
  if (sub) card.append(node('span', 'metrics-kpi-sub', sub));
  return card;
}

function makeMetricsPill(text, tone = '') {
  return node('span', tone ? `metrics-pill ${tone}` : 'metrics-pill', text);
}

function renderMetrics(m) {
  metricsSnapshot = m || null;
  const kpiBox = $('metrics-kpi');
  const breakdownBox = $('metrics-breakdown');
  const toolsBox = $('metrics-tools');
  const frictionBox = $('metrics-friction');
  const uptimeEl = $('metrics-uptime');
  if (!kpiBox || !breakdownBox || !toolsBox || !frictionBox) return;

  kpiBox.replaceChildren();
  breakdownBox.replaceChildren();
  toolsBox.replaceChildren();
  frictionBox.replaceChildren();

  if (!m) {
    if (uptimeEl) uptimeEl.textContent = '运行 --';
    toolsBox.append(node('div', 'empty', '暂无指标数据。'));
    frictionBox.append(node('div', 'empty', '暂无摩擦事件。'));
    return;
  }

  if (uptimeEl) uptimeEl.textContent = `运行 ${formatDurationMs(m.uptime_ms)}`;

  const outerEntries = Object.entries(m.outer_tools || {});
  const innerEntries = Object.entries(m.inner_ops || {});
  const totalCalls =
    outerEntries.reduce((acc, [, s]) => acc + (s.calls || 0), 0) +
    innerEntries.reduce((acc, [, s]) => acc + (s.calls || 0), 0);
  const totalErrors =
    outerEntries.reduce((acc, [, s]) => acc + (s.errors || 0), 0) +
    innerEntries.reduce((acc, [, s]) => acc + (s.errors || 0), 0);

  const cm = m.code_mode || {};
  const erg = m.ergonomics || {};
  const autoHeals =
    (erg.alias_rewrites || 0) +
    (erg.bound_clamps || 0) +
    (erg.shell_hints_emitted || 0) +
    (erg.sandbox_tips_emitted || 0);
  const occTotal = (erg.occ_cache_hits || 0) + (erg.occ_cache_misses || 0);

  kpiBox.append(
    makeKpiCard('总调用数', totalCalls, `外层 ${outerEntries.length} 类 · 原语 ${innerEntries.length} 类`),
    makeKpiCard('整体成功率', totalCalls > 0 ? formatPercent(m.overall_success_rate) : '--', `错误 ${totalErrors}`),
    makeKpiCard(
      '单 Cell 平均扇出',
      (cm.cells_total || 0) > 0 ? Number(m.avg_ops_per_cell || 0).toFixed(2) : '0.00',
      `Cell ${cm.cells_total || 0} · 原语 ${cm.inner_ops_total || 0}`
    ),
    makeKpiCard(
      'OCC 缓存命中率',
      occTotal > 0 ? formatPercent(m.occ_hit_rate) : '--',
      `命中 ${erg.occ_cache_hits || 0} / 总 ${occTotal}`
    ),
    makeKpiCard('自动自愈 / 纠偏', autoHeals, '别名 / 钳位 / Shell / Sandbox')
  );

  const cellCard = node('div', 'metrics-card');
  cellCard.append(node('div', 'metrics-card-title', 'Code Mode Cell 状态分布'));
  const cellPills = node('div', 'metrics-pill-list');
  cellPills.append(
    makeMetricsPill(`总计 ${cm.cells_total || 0}`),
    makeMetricsPill(`完成 ${cm.cells_completed || 0}`),
    makeMetricsPill(`失败 ${cm.cells_failed || 0}`, (cm.cells_failed || 0) > 0 ? 'err' : ''),
    makeMetricsPill(`Yielded ${cm.cells_yielded || 0}`, (cm.cells_yielded || 0) > 0 ? 'warn' : ''),
    makeMetricsPill(`取消 ${cm.cells_cancelled || 0}`),
    makeMetricsPill(`输出截断 ${cm.output_truncated_cells || 0}`, (cm.output_truncated_cells || 0) > 0 ? 'warn' : '')
  );
  cellCard.append(cellPills);

  const ergCard = node('div', 'metrics-card');
  ergCard.append(node('div', 'metrics-card-title', 'AI 友好度与纠偏明细'));
  const ergPills = node('div', 'metrics-pill-list');
  ergPills.append(
    makeMetricsPill(`别名重写 ${erg.alias_rewrites || 0}`),
    makeMetricsPill(`上限钳位 ${erg.bound_clamps || 0}`),
    makeMetricsPill(`Shell Hint ${erg.shell_hints_emitted || 0}`),
    makeMetricsPill(`Sandbox Tip ${erg.sandbox_tips_emitted || 0}`),
    makeMetricsPill(
      `read_many 溢出 ${erg.read_many_budget_overflows || 0}`,
      (erg.read_many_budget_overflows || 0) > 0 ? 'warn' : ''
    ),
    makeMetricsPill(`OCC 未命中 ${erg.occ_cache_misses || 0}`)
  );
  ergCard.append(ergPills);
  breakdownBox.append(cellCard, ergCard);

  const combinedRows = [];
  for (const [name, s] of outerEntries) {
    combinedRows.push({ kind: 'outer', kindLabel: '外层工具', name, stats: s, errorCodes: null });
  }
  for (const [name, s] of innerEntries) {
    combinedRows.push({
      kind: 'inner',
      kindLabel: '内层原语',
      name,
      stats: s,
      errorCodes: s.error_codes || null,
    });
  }
  combinedRows.sort((a, b) => (b.stats.calls || 0) - (a.stats.calls || 0) || a.name.localeCompare(b.name));

  if (!combinedRows.length) {
    toolsBox.append(node('div', 'empty', '暂无工具调用记录。执行 MCP 工具后这里会自动展示统计。'));
  } else {
    const table = node('table', 'metrics-table');
    const thead = node('thead');
    const headRow = node('tr');
    for (const [label, cls] of [
      ['类型', ''],
      ['名称', ''],
      ['调用数', 'num'],
      ['错误数', 'num'],
      ['平均耗时', 'num'],
      ['最大耗时', 'num'],
      ['高频错误码', ''],
    ]) {
      headRow.append(node('th', cls, label));
    }
    thead.append(headRow);
    table.append(thead);

    const tbody = node('tbody');
    for (const item of combinedRows) {
      const s = item.stats;
      const calls = s.calls || 0;
      const avgMs = calls > 0 ? (s.total_duration_ms || 0) / calls : 0;
      const tr = node('tr');

      const kindTd = node('td');
      kindTd.append(node('span', `metrics-kind ${item.kind}`, item.kindLabel));
      tr.append(kindTd);

      tr.append(node('td', 'mono', item.name));
      tr.append(node('td', 'num', String(calls)));
      tr.append(node('td', 'num', String(s.errors || 0)));
      tr.append(node('td', 'num', formatDurationMs(avgMs)));
      tr.append(node('td', 'num', formatDurationMs(s.max_duration_ms || 0)));

      const codeTd = node('td');
      if (item.errorCodes) {
        const topCodes = Object.entries(item.errorCodes)
          .sort((a, b) => b[1] - a[1] || a[0].localeCompare(b[0]))
          .slice(0, 3);
        if (topCodes.length) {
          const wrap = node('div', 'metrics-pill-list');
          for (const [code, count] of topCodes) {
            wrap.append(node('span', 'metrics-err-code', `${code}×${count}`));
          }
          codeTd.append(wrap);
        } else {
          codeTd.textContent = '-';
        }
      } else {
        codeTd.textContent = '-';
      }
      tr.append(codeTd);
      tbody.append(tr);
    }
    table.append(tbody);
    toolsBox.append(table);
  }

  const friction = [...(m.recent_friction || [])].reverse();
  if (!friction.length) {
    frictionBox.append(node('div', 'empty', '最近无摩擦事件，调用运行顺畅。'));
  } else {
    const table = node('table', 'metrics-table');
    const thead = node('thead');
    const headRow = node('tr');
    for (const [label, cls] of [
      ['时间', ''],
      ['主体', ''],
      ['工具 / 原语', ''],
      ['错误码', ''],
      ['耗时', 'num'],
    ]) {
      headRow.append(node('th', cls, label));
    }
    thead.append(headRow);
    table.append(thead);

    const tbody = node('tbody');
    for (const ev of friction.slice(0, 50)) {
      const tr = node('tr');
      tr.append(node('td', 'mono', formatTimestampMs(ev.ts_ms)));
      tr.append(node('td', 'mono', ev.principal || '-'));
      tr.append(node('td', 'mono', ev.tool || '-'));
      const codeTd = node('td');
      codeTd.append(node('span', 'metrics-err-code', ev.code || 'unknown'));
      tr.append(codeTd);
      tr.append(node('td', 'num', formatDurationMs(ev.duration_ms || 0)));
      tbody.append(tr);
    }
    table.append(tbody);
    frictionBox.append(table);
  }
}

async function refreshMetrics() {
  try {
    renderMetrics(await api('/api/metrics'));
  } catch (err) {
    if (session) toast(err.message);
  }
}

async function refresh() {
  if (refreshing) return;
  refreshing = true;
  try {
    const state = await api('/api/state');
    render(state);
    try {
      renderMetrics(await api('/api/metrics'));
    } catch {
      // Keep console responsive even if metrics endpoint transiently fails.
    }
  } catch (err) {
    if (session) toast(err.message);
  } finally {
    refreshing = false;
  }
}

function handleCreateClient(event) {
  event.preventDefault();
  setDialogError('create-error', '');
  const form = event.currentTarget;
  const access = form.elements.access.value;
  const scopes = ACCESS_SCOPES[access] || ACCESS_SCOPES.yolo;
  const pathMode = form.elements.path_mode?.value || 'all';
  const promptMode = form.elements.prompt_mode?.value || 'auto';
  const toolSurface = form.elements.tool_surface?.value || 'auto';
  const parsedRoots = parseRoots(form.elements.roots.value);
  if (pathMode !== 'all' && parsedRoots.length === 0) {
    setDialogError(
      'create-error',
      pathMode === 'deny' ? '请至少填写一个要屏蔽的绝对路径' : '请至少填写一个要授权的绝对目录'
    );
    form.elements.roots?.focus();
    return;
  }
  return withButtonLock(
    $('issue-button'),
    async () => {
      const payload = {
        label: form.elements.label.value,
        scopes,
        path_mode: pathMode,
        ttl_hours: Number(form.elements.days.value) * 24,
        remote: form.elements.target.value === 'remote',
      };
      if (pathMode === 'allow') {
        payload.roots = parsedRoots;
      } else if (pathMode === 'deny') {
        payload.denied_paths = parsedRoots;
      }
      if (promptMode !== 'auto') {
        payload.mode = promptMode;
      }
      if (toolSurface !== 'auto') {
        payload.surface = toolSurface;
      }
      const principal = form.elements.principal?.value.trim();
      if (principal) payload.principal = principal;
      const defaultCwd = form.elements.default_cwd?.value.trim();
      if (defaultCwd) payload.default_cwd = defaultCwd;
      const data = await api('/api/credentials', payload);
      $('create-dialog').close();
      showSecret(data);
      await refresh();
    },
    'create-error'
  );
}

function handleSaveRoots(event) {
  event.preventDefault();
  setDialogError('roots-error', '');
  if (!editingRootsId) {
    setDialogError('roots-error', '未选中要更新的客户端，请重新打开策略弹窗');
    return;
  }
  const form = event.currentTarget;
  const pathMode = form.elements.path_mode?.value || 'all';
  const promptMode = form.elements.prompt_mode?.value || 'auto';
  const toolSurface = form.elements.tool_surface?.value || 'auto';
  const parsedRoots = parseRoots(form.elements.roots.value);
  if (pathMode !== 'all' && parsedRoots.length === 0) {
    setDialogError(
      'roots-error',
      pathMode === 'deny' ? '请至少填写一个要屏蔽的绝对路径' : '请至少填写一个要授权的绝对目录'
    );
    form.elements.roots?.focus();
    return;
  }
  return withButtonLock(
    $('roots-save'),
    async () => {
      const defaultCwd = form.elements.default_cwd?.value.trim() || '';
      const payload = {
        path_mode: pathMode,
        mode: promptMode,
        surface: toolSurface,
        default_cwd: defaultCwd ? defaultCwd : null,
      };
      if (pathMode === 'allow') {
        payload.roots = parsedRoots;
      } else if (pathMode === 'deny') {
        payload.denied_paths = parsedRoots;
      }
      await api(`/api/credentials/${encodeURIComponent(editingRootsId)}/roots`, payload);
      $('roots-dialog').close();
      toast('访问策略已更新（路径策略即时生效，提示词模式与工具暴露面需客户端重连或刷新工具列表）');
      await refresh();
    },
    'roots-error'
  );
}

function handleClientAction(event) {
  const btn = event.target.closest('button[data-action]');
  if (!btn || btn.disabled) return;
  if (!snapshot?.clients) return;
  const client = snapshot.clients.find(c => c.id === btn.dataset.id);
  if (!client) return;
  if (btn.dataset.action === 'roots') {
    editingRootsId = client.id;
    const form = $('roots-form');
    const pathMode = effectivePathMode(client);
    $('roots-title').textContent = `更新「${client.label}」的访问策略`;
    setDialogError('roots-error', '');
    syncAutoPromptOption(form);
    form.elements.path_mode.value = pathMode;
    form.elements.prompt_mode.value = client.mode || 'auto';
    if (form.elements.tool_surface) {
      form.elements.tool_surface.value = client.surface || 'auto';
    }
    if (form.elements.default_cwd) {
      form.elements.default_cwd.value = client.default_cwd || '';
    }
    const defaultRoots = snapshot.default_cwd ? [snapshot.default_cwd] : [];
    pathDrafts.roots = {
      all: '',
      allow: (client.roots?.length ? client.roots : defaultRoots).join('\n'),
      deny: (client.denied_paths || []).join('\n'),
    };
    form.elements.roots.value = pathDrafts.roots[pathMode] || '';
    form.dataset.activePathMode = pathMode;
    syncPathModeUI('roots', form);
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
            remote: !!snapshot?.ssh_mcp,
          })
        )
    );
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

  $('create-dialog').addEventListener('close', () => {
    setDialogError('create-error', '');
  });

  $('roots-dialog').addEventListener('close', () => {
    editingRootsId = '';
    pathDrafts.roots = { all: '', allow: '', deny: '' };
    delete $('roots-form').dataset.activePathMode;
    setDialogError('roots-error', '');
  });

  $('confirm-dialog').addEventListener('close', () => {
    setDialogError('confirm-error', '');
  });

  $('confirm-cancel').onclick = () => $('confirm-dialog').close();

  $('new-client').onclick = () => {
    const form = $('client-form');
    form.reset();
    setDialogError('create-error', '');
    syncAutoPromptOption(form);
    form.elements.access.value = 'yolo';
    form.elements.path_mode.value = 'all';
    form.elements.prompt_mode.value = 'auto';
    if (form.elements.tool_surface) {
      form.elements.tool_surface.value = 'auto';
    }
    if (form.elements.default_cwd) {
      form.elements.default_cwd.value = '';
    }
    pathDrafts.create = { all: '', allow: snapshot?.default_cwd || '', deny: '' };
    form.elements.roots.value = '';
    form.dataset.activePathMode = 'all';
    form.elements.target.value = snapshot?.ssh_mcp ? 'remote' : 'local';
    $('target-label').hidden = !snapshot?.ssh_mcp;
    syncPathModeUI('create', form);
    $('create-dialog').showModal();
  };

  $('client-form').elements.path_mode.addEventListener('change', () => {
    setDialogError('create-error', '');
    syncPathModeUI('create', $('client-form'), { preserveDraft: true });
  });
  $('roots-form').elements.path_mode.addEventListener('change', () => {
    setDialogError('roots-error', '');
    syncPathModeUI('roots', $('roots-form'), { preserveDraft: true });
  });

  $('client-form').onsubmit = handleCreateClient;
  $('roots-form').onsubmit = handleSaveRoots;
  $('clients').addEventListener('click', handleClientAction);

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
  $('copy-endpoint').onclick = () => {
    if (!snapshot?.local_mcp) return;
    copy(snapshot.local_mcp);
  };
  if ($('metrics-refresh')) {
    $('metrics-refresh').onclick = () => withButtonLock($('metrics-refresh'), refreshMetrics);
  }
  if ($('metrics-reset')) {
    $('metrics-reset').onclick = () => {
      ask(
        '重置 AI 诊断指标？',
        '将清空内存中的工具调用计数、耗时分布、纠偏统计与最近摩擦事件。不会影响运行中的任务或客户端凭证。',
        async () => {
          const data = await api('/api/metrics/reset', {});
          if (data?.metrics) renderMetrics(data.metrics);
          toast('指标已重置');
        }
      );
    };
  }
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
