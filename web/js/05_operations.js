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
    pills.push(`活跃 Cell: ${s.active_cells}`);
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
  disabledLabel = '',
}) {
  const row = node('div', 'task');
  row.append(node('span', 'task-tool', tool));

  const place = node('div');
  place.append(
    node('div', 'task-place', cwd),
    node('div', 'task-owner', ownerLabel)
  );
  row.append(place, node('span', `status ${statusClass}`, statusLabel));

  const btn = node('button', 'stop', canAct ? actLabel : disabledLabel);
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
    container.append(node('div', 'empty', '持久进程 / 终端会话会出现在这里。'));
    return;
  }

  for (const t of list) {
    const owner = (s.clients || []).find(c => c.principal === t.owner);
    const active = ['starting', 'running', 'closing'].includes(t.state);
    const hasDims = Number.isFinite(t.rows) && Number.isFinite(t.cols) && t.rows > 0 && t.cols > 0;
    const modeTag = t.pty === false ? '[PIPE]' : hasDims ? `[PTY ${t.rows}x${t.cols}]` : '[PTY]';
    const hasProcId = t.id != null && String(t.id) !== '';
    const termId = hasProcId ? String(t.id) : t.terminal_id != null ? String(t.terminal_id) : '';
    const displayId = hasProcId ? termId.slice(0, 10) : termId.slice(0, 8);
    const stateLabel = Object.hasOwn(termStateText, t.state) ? termStateText[t.state] : t.state;
    container.append(
      buildTaskRow({
        tool: `${t.program || 'terminal'} ${modeTag}`,
        cwd: t.cwd,
        ownerLabel: [owner?.label || t.owner || '未知', displayId].filter(Boolean).join(' · '),
        statusClass: active ? 'running' : t.state,
        statusLabel: stateLabel,
        action: 'close-terminal',
        id: termId,
        canAct: active && t.state !== 'closing' && Boolean(termId),
        actLabel: '关闭',
        disabledLabel: t.state === 'closing' ? '关闭中' : '',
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
        statusLabel: Object.hasOwn(statusText, t.status) ? statusText[t.status] : t.status,
        action: 'stop',
        id: t.task_id,
        canAct: canStop,
        actLabel: '停止',
      })
    );
  }
}

function renderConnect(s) {
  const section = $('connect-section');
  const meta = $('connect-meta');
  const container = $('connect-endpoints');
  if (!section || !meta || !container) return;

  const c = s.connect;
  if (!c || typeof c !== 'object') {
    section.hidden = true;
    meta.textContent = '';
    meta.className = 'refresh-note';
    container.replaceChildren();
    return;
  }

  section.hidden = false;
  const stale = Boolean(c.stale);
  const ageText = typeof c.age_secs === 'number' ? `${c.age_secs}s 前更新` : '';
  const pidText = typeof c.pid === 'number' ? `PID ${c.pid}` : '';
  meta.textContent = [stale ? '快照已过期 (stale)' : '在线快照', pidText, ageText]
    .filter(Boolean)
    .join(' · ');
  meta.className = stale ? 'refresh-note connect-stale' : 'refresh-note';

  container.replaceChildren();
  const endpoints = Array.isArray(c.endpoints) ? c.endpoints : [];
  if (!endpoints.length) {
    container.append(node('div', 'empty', '未配置任何连接器端点。'));
    return;
  }

  for (const ep of endpoints) {
    const row = node('div', 'task connect-ep');
    const name = ep?.name ? String(ep.name) : 'endpoint';
    const kind = ep?.kind ? String(ep.kind) : 'unknown';
    const state = ep?.state ? String(ep.state) : 'unknown';
    const reconnects = Number.isFinite(Number(ep?.reconnects)) ? Math.max(0, Math.floor(Number(ep.reconnects))) : 0;
    const detail = ep?.detail ? String(ep.detail) : stale ? '状态快照超时未更新' : '运行正常';

    row.append(node('span', 'task-tool', `${name} [${kind}]`));
    const info = node('div');
    info.append(
      node('div', 'task-place', detail),
      node('div', 'task-owner', `重连 ${reconnects} 次`)
    );
    const statusClass = stale
      ? 'failed'
      : state === 'connected'
        ? 'running'
        : state === 'stopped'
          ? 'failed'
          : '';
    row.append(info, node('span', `status ${statusClass}`.trim(), state));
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
      ? `${Object.hasOwn(tunnelStateText, s.tunnel.state) ? tunnelStateText[s.tunnel.state] : s.tunnel.state}${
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

  renderConnect(s);
  renderClients(s, now);
  renderTerminals(s);
  renderTasks(s);
}

async function refresh({ force = true } = {}) {
  if (refreshing) {
    if (force) refreshQueued = true;
    return;
  }
  refreshing = true;
  const epoch = authEpoch;
  const controller = typeof AbortController === 'function' ? new AbortController() : null;
  activePollAbort = controller;
  const signal = controller?.signal;
  try {
    const state = await api('/api/state', undefined, signal);
    if (epoch !== authEpoch || !session) return;
    render(state);
    const seq = ++metricsSeq;
    try {
      const metrics = await api('/api/metrics', undefined, signal);
      if (seq !== metricsSeq || epoch !== authEpoch || !session) return;
      renderMetrics(metrics);
    } catch (err) {
      if (err?.name === 'AbortError' || epoch !== authEpoch) return;
      if (session) toast(`指标加载失败: ${err.message}`);
    }
  } catch (err) {
    if (err?.name === 'AbortError' || epoch !== authEpoch) return;
    if (session) toast(err.message);
  } finally {
    if (activePollAbort === controller) activePollAbort = null;
    if (epoch === authEpoch) {
      refreshing = false;
      if (refreshQueued && session) {
        refreshQueued = false;
        await refresh({ force: false });
      } else {
        refreshQueued = false;
      }
    }
  }
}
