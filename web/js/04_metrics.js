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
