// Complete Telemetry, Friction Radar & AI Ergonomics Metrics rendering with CSP-safe native SVG visualizations.
import { buildCellStackedBar, buildGaugesRow, buildToolsBarChart } from "./charts.js";
import { button, confirmAction, el, emptyBox, pill, sectionCard } from "./dom.js";
import { t } from "./i18n.js";
import { formatBytes, formatDurationMs, formatPercent, store } from "./state.js";

const AGENT_LABELS = {
  antigravity: "Antigravity",
  codex: "OpenAI Codex",
  claude_code: "Claude Code",
  gemini_cli: "Gemini CLI",
  cursor: "Cursor",
  ide_agent: "IDE Agent",
  generic: "Generic MCP",
};

function num(v) {
  const n = Number(v);
  return Number.isFinite(n) && n > 0 ? n : 0;
}

function formatAgentLabel(kind) {
  const key = String(kind || "generic");
  return Object.hasOwn(AGENT_LABELS, key) ? AGENT_LABELS[key] : key;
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

function buildAgentEfficiencyTable(byAgent) {
  const entries = Object.entries(byAgent || {});
  if (entries.length === 0) {
    return emptyBox(t("暂无分宿主编排统计。"));
  }
  entries.sort((a, b) => num(b[1]?.inner_ops_total) - num(a[1]?.inner_ops_total) || num(b[1]?.cells_total) - num(a[1]?.cells_total));

  const tbody = el("tbody");
  for (const [kind, s] of entries) {
    const cells = num(s.cells_total);
    const completed = num(s.cells_completed);
    const failed = num(s.cells_failed);
    const ops = num(s.inner_ops_total);
    const avgOps = cells > 0 ? num(s.avg_ops_per_cell ?? ops / cells).toFixed(2) : "--";
    const hasActivity = ops > 0 || cells > 0;
    const rawBytes = num(s.raw_output_bytes_total);
    const outBytes = num(s.output_bytes_total);
    const compRatio = rawBytes > 0 ? formatPercent(num(s.compression_savings_ratio)) : formatPercent(0);

    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, pill(formatAgentLabel(kind), kind === "generic" ? "" : "accent")),
        el("td", "num", failed > 0 ? t("{a}/{b} ({c} 失败)", { a: completed, b: cells, c: failed }) : `${completed}/${cells}`),
        el("td", "num", String(ops)),
        el("td", "num", avgOps),
        el("td", "num", hasActivity ? formatPercent(s.success_rate) : "--"),
        el("td", "num", `${num(s.dialect_hits)} / ${num(s.alias_rewrites)} / ${num(s.unknown_fields)}`),
        el("td", "num", rawBytes > 0 ? `${formatBytes(rawBytes)} -> ${formatBytes(outBytes)} (-${compRatio})` : formatBytes(outBytes)),
      ),
    );
  }

  return el(
    "div",
    { id: "metrics-by-agent", class: "data-table-wrap" },
    el(
      "table",
      "data-table",
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", {}, t("编码宿主")),
          el("th", {}, t("Cell (完成/总计)")),
          el("th", {}, t("原语调用")),
          el("th", {}, "ops/cell"),
          el("th", {}, t("成功率")),
          el("th", {}, t("方言 / 重写 / 未知字段")),
          el("th", {}, t("字节压缩 (原始 -> 投递)")),
        ),
      ),
      tbody,
    ),
  );
}

function buildTopFrictionRankCard(id, title, items, emptyText, tone) {
  const list = Array.isArray(items) ? items : [];
  if (list.length === 0) {
    return el("div", { id, class: "metrics-card" }, el("div", "metrics-card-title", title), emptyBox(emptyText));
  }
  const tbody = el("tbody");
  for (const row of list.slice(0, 10)) {
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, pill(formatAgentLabel(row.agent), "accent")),
        el("td", {}, el("code", {}, row.op || "--")),
        el("td", {}, el("code", {}, row.field || "--")),
        el("td", "num", pill(String(num(row.count)), tone)),
      ),
    );
  }
  return el(
    "div",
    { id, class: "metrics-card" },
    el("div", "metrics-card-title", title),
    el(
      "div",
      "data-table-wrap",
      el(
        "table",
        "data-table",
        el("thead", {}, el("tr", {}, el("th", {}, t("宿主")), el("th", {}, t("操作")), el("th", {}, t("参数名")), el("th", {}, t("次数")))),
        tbody,
      ),
    ),
  );
}

function buildMicroDeltaCandidatesCard(candidates) {
  const list = Array.isArray(candidates) ? candidates : [];
  if (list.length === 0) return null;
  const pills = list.map((c) =>
    pill(`${formatAgentLabel(c.agent)} · ${c.op}.${c.field} (${num(c.count)})`, "warn"),
  );
  return el(
    "div",
    { id: "metrics-micro-delta-candidates", class: "metrics-card" },
    el("div", "metrics-card-title", t("Micro-Delta 候选建议（只读，别名重写 >= 5）")),
    el("div", "pill-list", ...pills),
  );
}

function buildToolsTable(outerEntries, innerEntries) {
  const rows = [
    ...outerEntries.map(([name, s]) => ({ kind: t("外层"), tone: "ok", name, ...s })),
    ...innerEntries.map(([name, s]) => ({ kind: t("原语"), tone: "accent", name, ...s })),
  ];
  if (rows.length === 0) return emptyBox(t("暂无工具调用统计。"));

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
        el("tr", {}, el("th", {}, t("层级")), el("th", {}, t("名称")), el("th", {}, t("调用")), el("th", {}, t("错误")), el("th", {}, t("平均耗时")), el("th", {}, t("最大耗时"))),
      ),
      tbody,
    ),
  );
}

function buildFrictionTable(friction) {
  const list = Array.isArray(friction) ? friction : [];
  if (list.length === 0) return emptyBox(t("暂无最近摩擦事件。"));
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
      el("thead", {}, el("tr", {}, el("th", {}, t("工具 / 原语")), el("th", {}, t("错误码")), el("th", {}, "Principal"), el("th", {}, t("耗时")))),
      tbody,
    ),
  );
}

export function buildMetricsSection(m, { onReset, onRefresh, onChangeChartMetric } = {}) {
  const actions = [
    el("span", { id: "metrics-uptime", class: "pill accent" }, m ? t("运行 {dur}", { dur: formatDurationMs(m.uptime_ms) }) : t("运行 --")),
    button(t("刷新指标"), "quiet btn-sm", onRefresh, { iconName: "refresh" }),
    button(t("重置指标"), "danger btn-sm", async () => {
      const ok = await confirmAction({
        title: t("重置内存遥测指标"),
        message: t("确定清零当前进程中的所有工具调用统计、AI 友好度计数与摩擦记录？"),
        confirmLabel: t("确认重置"),
        danger: true,
      });
      if (ok) onReset?.();
    }, { id: "metrics-reset-btn", iconName: "trash" }),
  ];

  if (!m) {
    return sectionCard(
      t("AI 诊断与遥测指标"),
      t("纯内存统计调用频次、AI 友好度与脱敏错误码，不记录路径、命令或凭证。"),
      actions,
      [emptyBox(t("暂无指标数据。"))],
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
  const rawBytes = num(m.raw_output_bytes_total ?? outBytes);
  const compRatio = rawBytes > 0 ? formatPercent(num(m.compression_savings_ratio)) : "0.0%";
  const avgBytes = num(m.avg_output_bytes_per_cell ?? (cellsTotal > 0 ? outBytes / cellsTotal : 0));
  const occTotal = num(erg.occ_cache_hits) + num(erg.occ_cache_misses);

  const kpiGrid = el(
    "div",
    { id: "metrics-kpi", class: "metrics-kpi-grid" },
    kpiCard(t("总调用数"), totalCalls, t("外层 {a} 类 · 原语 {b} 类", { a: outerEntries.length, b: innerEntries.length })),
    kpiCard(t("整体成功率"), totalCalls > 0 ? formatPercent(m.overall_success_rate) : "--", t("错误 {n}", { n: totalErrors })),
    kpiCard(t("单 Cell 平均扇出"), cellsTotal > 0 ? num(m.avg_ops_per_cell).toFixed(2) : "0.00", t("Cell {cells} · 原语 {ops}", { cells: cellsTotal, ops: num(cm.inner_ops_total) })),
    kpiCard(t("单 Cell 均出字节"), cellsTotal > 0 ? formatBytes(avgBytes) : "--", t("累计 {total} · 压缩率 {ratio} · Spill {a}/{b}", { total: formatBytes(outBytes), ratio: compRatio, a: num(cm.spill_to_store_count), b: num(cm.spill_reads_count) })),
    kpiCard(t("OCC 缓存命中率"), occTotal > 0 ? formatPercent(m.occ_hit_rate) : "--", t("命中 {hits} / 总 {total}", { hits: num(erg.occ_cache_hits), total: occTotal })),
    kpiCard(t("Shell 压缩节省"), formatBytes(erg.shell_compact_bytes_saved), t("原始 {raw} · 下载 {m} · 策略拦截 {n}", { raw: formatBytes(rawBytes), m: num(erg.transfer_downloads), n: num(erg.policy_hook_denials) })),
  );

  const cellCard = el(
    "div",
    "metrics-card",
    el("div", "metrics-card-title", t("Code Mode Cell 与 Spill 分布")),
    buildCellStackedBar(cm),
    el(
      "div",
      "pill-list",
      pill(t("总计 {n}", { n: cellsTotal })),
      pill(t("完成 {n}", { n: num(cm.cells_completed) }), "ok"),
      pill(t("失败 {n}", { n: num(cm.cells_failed) }), num(cm.cells_failed) > 0 ? "err" : ""),
      pill(t("Yielded {n}", { n: num(cm.cells_yielded) }), num(cm.cells_yielded) > 0 ? "warn" : ""),
      pill(t("取消 {n}", { n: num(cm.cells_cancelled) })),
      pill(t("输出截断 {n}", { n: num(cm.output_truncated_cells) }), num(cm.output_truncated_cells) > 0 ? "warn" : ""),
      pill(t("Spill 落盘 {n}", { n: num(cm.spill_to_store_count) })),
      pill(t("Spill 回读 {n}", { n: num(cm.spill_reads_count) })),
    ),
  );

  const ergCard = el(
    "div",
    { id: "metrics-ergonomics", class: "metrics-card" },
    el("div", "metrics-card-title", t("AI 友好度与运行时能力指标")),
    el(
      "div",
      "erg-grid",
      pill(t("方言命中 {n}", { n: num(erg.dialect_hits) }), num(erg.dialect_hits) > 0 ? "ok" : ""),
      pill(t("别名重写 {n}", { n: num(erg.alias_rewrites) })),
      pill(t("未知字段 {n}", { n: num(erg.unknown_fields) }), num(erg.unknown_fields) > 0 ? "warn" : ""),
      pill(t("上限钳位 {n}", { n: num(erg.bound_clamps) })),
      pill(t("Dedent 自愈 {n}", { n: num(erg.dedent_edit_hits) }), num(erg.dedent_edit_hits) > 0 ? "ok" : ""),
      pill(t("Edit 未命中 {n}", { n: num(erg.edit_not_found_count) }), num(erg.edit_not_found_count) > 0 ? "warn" : ""),
      pill(t("Shell Hint {n}", { n: num(erg.shell_hints_emitted) })),
      pill(t("Sandbox Tip {n}", { n: num(erg.sandbox_tips_emitted) })),
      pill(t("音频输出 {n}", { n: num(erg.media_audio_emits) }), num(erg.media_audio_emits) > 0 ? "cyan" : ""),
      pill(t("流式下载 {n}", { n: num(erg.transfer_downloads) }), num(erg.transfer_downloads) > 0 ? "cyan" : ""),
      pill(t("Shell 压缩节省 {n}", { n: formatBytes(erg.shell_compact_bytes_saved) }), num(erg.shell_compact_bytes_saved) > 0 ? "ok" : ""),
      pill(t("总字节压缩 {n}", { n: compRatio }), rawBytes > outBytes ? "ok" : ""),
      pill(t("Proc 游标缺口 {n}", { n: num(erg.proc_cursor_gap_events) }), num(erg.proc_cursor_gap_events) > 0 ? "warn" : ""),
      pill(t("进度通知 {n}", { n: num(erg.progress_notifications_sent) })),
      pill(t("策略 Hook 拦截 {n}", { n: num(erg.policy_hook_denials) }), num(erg.policy_hook_denials) > 0 ? "err" : ""),
    ),
  );

  const frictionRadarGrid = el(
    "div",
    "metrics-grid-2",
    buildTopFrictionRankCard(
      "metrics-top-aliases",
      t("Top 10 回退别名重写榜"),
      m.top_alias_rewrites,
      t("暂无未公布别名重写记录。"),
      "warn",
    ),
    buildTopFrictionRankCard(
      "metrics-top-unknown-fields",
      t("Top 10 未知字段摩擦榜（零 PII 脱敏）"),
      m.top_unknown_fields,
      t("暂无未知字段报错记录。"),
      "err",
    ),
  );

  return sectionCard(
    t("AI 诊断与遥测指标"),
    t("分宿主统计编排效率、真实字节压缩率与零 PII 参数摩擦雷达，不记录路径、命令或凭证。"),
    actions,
    [
      buildGaugesRow(m, totalCalls, cellsTotal, occTotal),
      kpiGrid,
      el("div", "metrics-grid-2", cellCard, ergCard),
      el("h3", {}, t("分宿主编排效率对比")),
      buildAgentEfficiencyTable(m.by_agent),
      el("h3", {}, t("Top 10 参数摩擦排行榜")),
      frictionRadarGrid,
      buildMicroDeltaCandidatesCard(m.micro_delta_candidates),
      buildToolsBarChart(outerEntries, innerEntries, store.chartMetric || "calls", onChangeChartMetric),
      el("h3", {}, t("工具与原语明细")),
      buildToolsTable(outerEntries, innerEntries),
      el("h3", {}, t("最近摩擦事件")),
      buildFrictionTable(m.recent_friction),
    ],
  );
}
