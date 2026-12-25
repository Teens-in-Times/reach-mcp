// Complete Telemetry & AI Ergonomics Metrics rendering with CSP-safe native SVG visualizations.
import { buildCellStackedBar, buildGaugesRow, buildToolsBarChart } from "./charts.js";
import { button, confirmAction, el, emptyBox, pill, sectionCard } from "./dom.js";
import { formatBytes, formatDurationMs, formatPercent, store } from "./state.js";

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function kpiCard(label, value, sub) {
  return el(
    "div",
    "metrics-kpi-card",
    el("span", "meta-label", label),
    el("strong", {}, String(value)),
    sub ? el("span", "metrics-kpi-sub", sub) : null,
  );
}

function buildToolsTable(outerEntries, innerEntries) {
  const rows = [
    ...outerEntries.map(([name, s]) => ({ kind: "外层", tone: "ok", name, ...s })),
    ...innerEntries.map(([name, s]) => ({ kind: "原语", tone: "accent", name, ...s })),
  ];
  if (rows.length === 0) return emptyBox("暂无工具调用统计。");

  const tbody = el("tbody");
  for (const r of rows) {
    const avg = r.calls > 0 ? Math.round((r.total_duration_ms || 0) / r.calls) : 0;
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, pill(r.kind, r.tone)),
        el("td", {}, el("code", {}, r.name)),
        el("td", "num", String(r.calls || 0)),
        el("td", "num", r.errors > 0 ? pill(String(r.errors), "err") : "0"),
        el("td", "num", formatDurationMs(avg)),
        el("td", "num", formatDurationMs(r.max_duration_ms || 0)),
      ),
    );
  }
  return el(
    "div",
    "data-table-wrap",
    el(
      "table",
      "data-table",
      el(
        "thead",
        {},
        el("tr", {}, el("th", {}, "层级"), el("th", {}, "名称"), el("th", {}, "调用"), el("th", {}, "错误"), el("th", {}, "平均耗时"), el("th", {}, "最大耗时")),
      ),
      tbody,
    ),
  );
}

function buildFrictionTable(friction) {
  const list = Array.isArray(friction) ? friction : [];
  if (list.length === 0) return emptyBox("暂无最近摩擦事件。");
  const tbody = el("tbody");
  for (const item of list.slice(-20).reverse()) {
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", {}, item.tool || "--")),
        el("td", {}, pill(item.code || "ERR", "err")),
        el("td", {}, item.principal || "--"),
        el("td", "num", formatDurationMs(item.duration_ms || 0)),
      ),
    );
  }
  return el(
    "div",
    "data-table-wrap",
    el(
      "table",
      "data-table",
      el("thead", {}, el("tr", {}, el("th", {}, "工具 / 原语"), el("th", {}, "错误码"), el("th", {}, "Principal"), el("th", {}, "耗时"))),
      tbody,
    ),
  );
}

export function buildMetricsSection(m, { onReset, onRefresh, onChangeChartMetric } = {}) {
  const actions = [
    el("span", { id: "metrics-uptime", class: "pill accent" }, m ? `运行 ${formatDurationMs(m.uptime_ms)}` : "运行 --"),
    button("刷新指标", "quiet btn-sm", onRefresh, { iconName: "refresh" }),
    button("重置指标", "danger btn-sm", async () => {
      const ok = await confirmAction({
        title: "重置内存遥测指标",
        message: "确定清零当前进程中的所有工具调用统计、AI 友好度计数与摩擦记录？",
        confirmLabel: "确认重置",
        danger: true,
      });
      if (ok) onReset?.();
    }, { id: "metrics-reset-btn", iconName: "trash" }),
  ];

  if (!m) {
    return sectionCard(
      "AI 诊断与遥测指标",
      "纯内存统计调用频次、AI 友好度与脱敏错误码，不记录路径、命令或凭证。",
      actions,
      [emptyBox("暂无指标数据。")],
    );
  }

  const outerEntries = Object.entries(m.outer_tools || {});
  const innerEntries = Object.entries(m.inner_ops || {});
  const totalCalls =
    outerEntries.reduce((a, [, s]) => a + num(s.calls), 0) +
    innerEntries.reduce((a, [, s]) => a + num(s.calls), 0);
  const totalErrors =
    outerEntries.reduce((a, [, s]) => a + num(s.errors), 0) +
    innerEntries.reduce((a, [, s]) => a + num(s.errors), 0);

  const cm = m.code_mode || {};
  const erg = m.ergonomics || {};
  const cellsTotal = num(cm.cells_total);
  const outBytes = num(m.output_bytes_total ?? cm.output_bytes_total);
  const avgBytes = num(m.avg_output_bytes_per_cell ?? (cellsTotal > 0 ? outBytes / cellsTotal : 0));
  const occTotal = num(erg.occ_cache_hits) + num(erg.occ_cache_misses);

  const kpiGrid = el(
    "div",
    { id: "metrics-kpi", class: "metrics-kpi-grid" },
    kpiCard("总调用数", totalCalls, `外层 ${outerEntries.length} 类 · 原语 ${innerEntries.length} 类`),
    kpiCard("整体成功率", totalCalls > 0 ? formatPercent(m.overall_success_rate) : "--", `错误 ${totalErrors}`),
    kpiCard("单 Cell 平均扇出", cellsTotal > 0 ? num(m.avg_ops_per_cell).toFixed(2) : "0.00", `Cell ${cellsTotal} · 原语 ${num(cm.inner_ops_total)}`),
    kpiCard("单 Cell 均出字节", cellsTotal > 0 ? formatBytes(avgBytes) : "--", `累计 ${formatBytes(outBytes)} · Spill ${num(cm.spill_to_store_count)}/${num(cm.spill_reads_count)}`),
    kpiCard("OCC 缓存命中率", occTotal > 0 ? formatPercent(m.occ_hit_rate) : "--", `命中 ${num(erg.occ_cache_hits)} / 总 ${occTotal}`),
    kpiCard("Shell 压缩节省", formatBytes(erg.shell_compact_bytes_saved), `Git 调用 ${num(erg.git_calls)} · 下载 ${num(erg.transfer_downloads)}`),
  );

  const cellCard = el(
    "div",
    "metrics-card",
    el("div", "metrics-card-title", "Code Mode Cell 与 Spill 分布"),
    buildCellStackedBar(cm),
    el(
      "div",
      "pill-list",
      pill(`总计 ${cellsTotal}`),
      pill(`完成 ${num(cm.cells_completed)}`, "ok"),
      pill(`失败 ${num(cm.cells_failed)}`, num(cm.cells_failed) > 0 ? "err" : ""),
      pill(`Yielded ${num(cm.cells_yielded)}`, num(cm.cells_yielded) > 0 ? "warn" : ""),
      pill(`取消 ${num(cm.cells_cancelled)}`),
      pill(`输出截断 ${num(cm.output_truncated_cells)}`, num(cm.output_truncated_cells) > 0 ? "warn" : ""),
      pill(`Spill 落盘 ${num(cm.spill_to_store_count)}`),
      pill(`Spill 回读 ${num(cm.spill_reads_count)}`),
    ),
  );

  const ergCard = el(
    "div",
    { id: "metrics-ergonomics", class: "metrics-card" },
    el("div", "metrics-card-title", "AI 友好度与运行时能力指标"),
    el(
      "div",
      "erg-grid",
      pill(`别名重写 ${num(erg.alias_rewrites)}`),
      pill(`上限钳位 ${num(erg.bound_clamps)}`),
      pill(`Dedent 自愈 ${num(erg.dedent_edit_hits)}`, num(erg.dedent_edit_hits) > 0 ? "ok" : ""),
      pill(`Edit 未命中 ${num(erg.edit_not_found_count)}`, num(erg.edit_not_found_count) > 0 ? "warn" : ""),
      pill(`Shell Hint ${num(erg.shell_hints_emitted)}`),
      pill(`Sandbox Tip ${num(erg.sandbox_tips_emitted)}`),
      pill(`音频输出 ${num(erg.media_audio_emits)}`, num(erg.media_audio_emits) > 0 ? "cyan" : ""),
      pill(`流式下载 ${num(erg.transfer_downloads)}`, num(erg.transfer_downloads) > 0 ? "cyan" : ""),
      pill(`Git 只读调用 ${num(erg.git_calls)}`, num(erg.git_calls) > 0 ? "accent" : ""),
      pill(`Shell 压缩节省 ${formatBytes(erg.shell_compact_bytes_saved)}`, num(erg.shell_compact_bytes_saved) > 0 ? "ok" : ""),
      pill(`Proc 游标缺口 ${num(erg.proc_cursor_gap_events)}`, num(erg.proc_cursor_gap_events) > 0 ? "warn" : ""),
      pill(`进度通知 ${num(erg.progress_notifications_sent)}`),
      pill(`策略 Hook 拦截 ${num(erg.policy_hook_denials)}`, num(erg.policy_hook_denials) > 0 ? "err" : ""),
    ),
  );

  return sectionCard(
    "AI 诊断与遥测指标",
    "纯内存统计调用频次、AI 友好度与脱敏错误码，不记录路径、命令或凭证。",
    actions,
    [
      buildGaugesRow(m, totalCalls, cellsTotal, occTotal),
      kpiGrid,
      el("div", "metrics-grid-2", cellCard, ergCard),
      buildToolsBarChart(outerEntries, innerEntries, store.chartMetric || "calls", onChangeChartMetric),
      el("h3", {}, "工具与原语明细"),
      buildToolsTable(outerEntries, innerEntries),
      el("h3", {}, "最近摩擦事件"),
      buildFrictionTable(m.recent_friction),
    ],
  );
}
