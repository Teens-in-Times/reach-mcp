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
  $('new-client').onclick = openCreateClientDialog;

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
    if (btn && !btn.disabled && btn.dataset.id) {
      ask(
        '关闭这个进程/终端？',
        '将终止该 PTY / 管道子进程及其全部子进程树，会话不可恢复。',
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
          const epoch = authEpoch;
          const data = await api('/api/metrics/reset', {});
          if (epoch !== authEpoch || !session) return;
          metricsSeq += 1;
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
  if (await bootstrapAuth()) {
    await refresh({ force: true });
  }
})();

setInterval(() => {
  if (session && csrf && !document.hidden) refresh({ force: false });
}, 5000);
