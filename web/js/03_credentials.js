function syncAutoPromptOption(form) {
  const autoOption = form.elements.prompt_mode?.querySelector('option[value="auto"]');
  if (autoOption) {
    autoOption.textContent = snapshot?.effective_mode
      ? `跟随服务端默认（当前: ${formatPromptModeLabel(snapshot.effective_mode)}）`
      : '跟随服务端默认';
  }
  const autoSurfaceOption = form.elements.tool_surface?.querySelector('option[value="auto"]');
  if (autoSurfaceOption) {
    autoSurfaceOption.textContent = snapshot?.effective_surface
      ? `跟随服务端默认（当前: ${formatToolSurfaceLabel(snapshot.effective_surface)}）`
      : '跟随服务端默认';
  }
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
      ? new Intl.DateTimeFormat('zh-CN', { month: 'numeric', day: 'numeric', year: 'numeric' }).format(
          new Date(c.expires_at * 1000)
        )
      : '不限期';
    const stateLabel = c.revoked ? '已撤销' : expired ? '已过期' : `${expiry} 到期`;
    info.append(node('div', 'client-detail', `${c.id.slice(0, 8)} · ${c.principal} · ${stateLabel}`));

    const pathMode = effectivePathMode(c);
    const rootsBox = node('div', 'roots-list');
    if (pathMode === 'all') {
      rootsBox.append(node('span', 'root-chip root-all', '全目录放行（保护 Reach 自身）'));
    } else if (pathMode === 'deny') {
      rootsBox.append(node('span', 'root-chip root-deny', '黑名单屏蔽'));
      for (const d of c.denied_paths || []) rootsBox.append(node('span', 'root-chip root-deny', d));
    } else {
      const roots = c.roots?.length ? c.roots : [s.default_cwd];
      for (const r of roots) rootsBox.append(node('span', 'root-chip', r));
    }
    if (c.default_cwd) rootsBox.append(node('span', 'root-chip root-cwd', `默认目录: ${c.default_cwd}`));
    info.append(rootsBox);
    row.append(info);

    const tags = node('div', 'tags');
    const hasExec = c.scopes.includes('exec') || c.scopes.includes('*');
    const hasTerm = c.scopes.includes('terminal') || c.scopes.includes('*');
    tags.append(node('span', `tag${hasExec || hasTerm ? ' exec' : ''}`, formatAccessLabel(c.scopes)));
    if (c.mode) {
      const modeLabel = Object.hasOwn(promptModeText, c.mode) ? `${promptModeText[c.mode]} 模式` : c.mode;
      tags.append(node('span', 'tag mode', modeLabel));
    }
    if (c.surface) tags.append(node('span', 'tag mode', formatToolSurfaceLabel(c.surface)));
    if (c.revoked) tags.append(node('span', 'tag revoked', '已撤销'));
    row.append(tags);

    const actions = node('div', 'row-actions');
    for (const [action, label] of [['roots', '策略'], ['rotate', '轮换'], ['revoke', '撤销']]) {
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
      if (pathMode === 'allow') payload.roots = parsedRoots;
      else if (pathMode === 'deny') payload.denied_paths = parsedRoots;
      if (promptMode !== 'auto') payload.mode = promptMode;
      if (toolSurface !== 'auto') payload.surface = toolSurface;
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
      if (pathMode === 'allow') payload.roots = parsedRoots;
      else if (pathMode === 'deny') payload.denied_paths = parsedRoots;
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
  if (!btn || btn.disabled || !snapshot?.clients) return;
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
    if (form.elements.tool_surface) form.elements.tool_surface.value = client.surface || 'auto';
    if (form.elements.default_cwd) form.elements.default_cwd.value = client.default_cwd || '';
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

function openCreateClientDialog() {
  const form = $('client-form');
  form.reset();
  setDialogError('create-error', '');
  syncAutoPromptOption(form);
  form.elements.access.value = 'yolo';
  form.elements.path_mode.value = 'all';
  form.elements.prompt_mode.value = 'auto';
  if (form.elements.tool_surface) form.elements.tool_surface.value = 'auto';
  if (form.elements.default_cwd) form.elements.default_cwd.value = '';
  pathDrafts.create = { all: '', allow: snapshot?.default_cwd || '', deny: '' };
  form.elements.roots.value = '';
  form.dataset.activePathMode = 'all';
  form.elements.target.value = snapshot?.ssh_mcp ? 'remote' : 'local';
  $('target-label').hidden = !snapshot?.ssh_mcp;
  syncPathModeUI('create', form);
  $('create-dialog').showModal();
}
