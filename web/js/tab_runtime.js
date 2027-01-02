// Tab 4: Unified Runtime & Observatory — Telemetry v2 diagnosis, orchestration radar, live processes/rollback, and full-height logs.
import { formatCompactCount } from "./charts.js";
import { $, button, confirmAction, el, pill, pillDot, sectionCard } from "./dom.js";
import { icon } from "./icons.js";
import { t } from "./i18n.js";
import { buildLogViewerBody, renderLogViewportInto } from "./log_viewer.js";
import { buildMetricsSection, buildPrivacyBadge } from "./metrics.js";
import { formatBytes, formatDurationMs, formatPercent, store } from "./state.js";

const RUNTIME_SUBVIEWS = ["diagnosis", "preferences", "live", "logs"];

function opsStandby(iconName, message, hint) {
  return el(
    "div",
    "ops-standby",
    el("span", "ops-standby-icon", icon(iconName, "ico")),
    el(
      "div",
      "ops-standby-copy",
      el("span", "ops-standby-msg", message),
      hint ? el("span", "ops-standby-hint mono", hint) : null,
    ),
  );
}

function cellKpi(label, value, sub) {
  return el(
    "div",
    "metrics-kpi-card",
    el("span", "meta-label", label),
    el("strong", {}, String(value)),
    sub ? el("span", "metrics-kpi-sub", sub) : null,
  );
}

function buildCellTelemetryBody(snap) {
  const summary = snap?.summary || null;
  const cells = Array.isArray(snap?.cells) ? snap.cells : [];
  if (!summary && cells.length === 0) {
    return [opsStandby("code", t("暂无已完成的代码沙箱 Cell 遥测记录。"), t("沙箱执行后自动记录扇出与压缩比"))];
  }
  const rawBytes = Number(summary?.total_raw_intermediate_bytes || 0);
  const retBytes = Number(summary?.total_returned_bytes || 0);
  const ratio = rawBytes > 0 ? Math.max(0, (rawBytes - retBytes) / rawBytes) : 0;

  const kpiGrid = el(
    "div",
    "metrics-kpi-grid",
    cellKpi(
      t("累计完成 Cell"),
      summary?.total_cells ?? cells.length,
      t("成功 {ok} · 失败 {fail}", { ok: summary?.successful_cells ?? 0, fail: summary?.failed_cells ?? 0 }),
    ),
    cellKpi(
      t("内部工具扇出"),
      summary?.total_inner_tool_calls ?? 0,
      t("已折叠 {n} 轮往返", { n: summary?.total_turns_collapsed ?? 0 }),
    ),
    cellKpi(
      t("估算节省 Token"),
      summary?.total_estimated_tokens_saved ?? 0,
      `${formatBytes(rawBytes)} -> ${formatBytes(retBytes)}`,
    ),
    cellKpi(
      t("中间态压缩率"),
      rawBytes > 0 ? formatPercent(ratio) : "--",
      t("最近保留 {n} 条 Cell", { n: cells.length }),
    ),
  );

  if (cells.length === 0) {
    return [
      el(
        "div",
        "cell-idle-shell",
        kpiGrid,
        el(
          "div",
          "ops-standby-foot",
          el("span", "dot"),
          el("span", "ops-standby-msg", t("暂无已完成的代码沙箱 Cell 遥测记录。")),
          el("span", "ops-standby-hint mono", t("待机采样中")),
        ),
      ),
    ];
  }

  const tbody = el("tbody");
  for (const c of cells.slice(0, 15)) {
    const toolsSummary = Array.isArray(c.calls) && c.calls.length > 0
      ? `${c.tool_call_count ?? c.calls.length} (${c.calls.slice(0, 3).map((x) => x.tool).join(", ")}${c.calls.length > 3 ? "…" : ""})`
      : String(c.tool_call_count ?? 0);
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", "small", c.cell_id || "--")),
        el("td", {}, c.principal || "--"),
        el("td", {}, toolsSummary),
        el("td", "num", `${formatBytes(c.raw_intermediate_bytes || 0)} -> ${formatBytes(c.returned_bytes || 0)}`),
        el("td", "num", pill(`~${c.estimated_tokens_saved ?? 0} tok`, (c.estimated_tokens_saved || 0) > 0 ? "ok" : "")),
        el("td", "num", formatDurationMs(c.duration_ms || 0)),
        el("td", {}, pill(c.ok ? (c.spilled ? "OK · spill" : "OK") : "ERR", c.ok ? (c.spilled ? "warn" : "ok") : "err")),
      ),
    );
  }
  const table = el(
    "div",
    "data-table-wrap",
    el(
      "table",
      "data-table",
      el(
        "thead",
        {},
        el(
          "tr",
          {},
          el("th", {}, "Cell ID"),
          el("th", {}, "Principal"),
          el("th", {}, t("内部调用")),
          el("th", {}, t("中间 -> 返回")),
          el("th", {}, t("省 Token")),
          el("th", {}, t("耗时")),
          el("th", {}, t("状态")),
        ),
      ),
      tbody,
    ),
  );
  return [kpiGrid, table];
}

function buildTerminalsTable(terminals, onClose) {
  if (!terminals || terminals.length === 0) return opsStandby("terminal", t("暂无活跃或近期持久终端。"), t("Standby · PTY / Pipe 就绪"));
  const tbody = el("tbody");
  for (const term of terminals) {
    const active = term.state === "running";
    const tid = term.id || term.terminal_id || "--";
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", "small", tid)),
        el("td", {}, term.program || "--"),
        el("td", {}, term.owner || "--"),
        el("td", {}, pill(term.pty ? "PTY" : "Pipe", term.pty ? "accent" : "")),
        el("td", {}, pillDot(term.state || "--", active ? "ok" : "", active)),
        el("td", "num", term.pid != null ? String(term.pid) : "--"),
        el(
          "td",
          {},
          active
            ? button(t("关闭"), "danger btn-sm", async () => {
                const ok = await confirmAction({
                  title: t("关闭持久终端 {tid}", { tid }),
                  message: t("将立即终止进程树（{prog} · PID {pid}），确定继续？", { prog: term.program || "process", pid: term.pid ?? "--" }),
                  confirmLabel: t("强制关闭"),
                  danger: true,
                });
                if (ok) onClose?.(tid);
              }, { iconName: "stop" })
            : el("span", "muted small", "--"),
        ),
      ),
    );
  }
  return el(
    "div",
    "data-table-wrap",
    el(
      "table",
      "data-table",
      el("thead", {}, el("tr", {}, el("th", {}, "ID"), el("th", {}, t("程序")), el("th", {}, "Owner"), el("th", {}, t("模式")), el("th", {}, t("状态")), el("th", {}, "PID"), el("th", {}, t("操作")))),
      tbody,
    ),
  );
}

function buildRecentChangesTable(groups, onRollback) {
  if (!groups || groups.length === 0) return opsStandby("rotate", t("暂无可回退的近期文件变更。"), t("每次写入/编辑自动建立可逆镜像"));
  const tbody = el("tbody");
  for (const g of groups) {
    const files = Array.isArray(g.files) ? g.files : [];
    const fileLabel = files.length <= 2 ? files.join(", ") : t("{prefix} 等 {n} 个文件", { prefix: files.slice(0, 2).join(", "), n: files.length });
    const rbBtn = button(t("回退"), "danger btn-sm", async () => {
      const ok = await confirmAction({
        title: t("回退变更组 {id}", { id: g.group_id || "--" }),
        message: t("将按逆序恢复 {n} 个文件（{files}）至变更前镜像，若文件已被外部修改则会安全拒绝。确定继续？", { n: files.length || 1, files: fileLabel }),
        confirmLabel: t("确认回退"),
        danger: true,
      });
      if (ok) onRollback?.({ group_id: g.group_id, owner: g.owner });
    });
    rbBtn.disabled = Boolean(store.rollbackInFlight);
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", "small", g.group_id || "--")),
        el("td", {}, g.owner || "--"),
        el("td", {}, (g.tools || []).join(", ") || "--"),
        el("td", {}, fileLabel || "--"),
        el("td", "num", String(g.task_count ?? 1)),
        el("td", {}, rbBtn),
      ),
    );
  }
  return el(
    "div",
    "data-table-wrap",
    el(
      "table",
      "data-table",
      el("thead", {}, el("tr", {}, el("th", {}, t("分组 / Cell")), el("th", {}, "Owner"), el("th", {}, t("操作类型")), el("th", {}, t("涉及文件")), el("th", {}, t("提交数")), el("th", {}, t("回退")))),
      tbody,
    ),
  );
}

function buildTasksTable(tasks, onCancel) {
  if (!tasks || tasks.length === 0) return opsStandby("activity", t("暂无近期任务记录。"), t("Standby · 仅记录元数据"));
  const tbody = el("tbody");
  for (const task of tasks) {
    const cancellable = task.state === "running" || task.state === "queued";
    const tone = task.state === "running" ? "warn" : task.state === "completed" ? "ok" : task.state === "failed" ? "err" : "";
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", "small", task.id || "--")),
        el("td", {}, task.kind || task.operation || "--"),
        el("td", {}, task.owner || "--"),
        el("td", {}, pillDot(task.state || "--", tone, task.state === "running")),
        el(
          "td",
          {},
          cancellable
            ? button(t("取消"), "danger btn-sm", async () => {
                const ok = await confirmAction({
                  title: t("取消任务 {id}", { id: task.id || "--" }),
                  message: t("确定向该运行中或排队中的任务发送取消信号？"),
                  confirmLabel: t("取消任务"),
                  danger: true,
                });
                if (ok) onCancel?.(task.id);
              }, { iconName: "stop" })
            : el("span", "muted small", "--"),
        ),
      ),
    );
  }
  return el(
    "div",
    "data-table-wrap",
    el(
      "table",
      "data-table",
      el("thead", {}, el("tr", {}, el("th", {}, t("任务 ID")), el("th", {}, t("类型")), el("th", {}, "Owner"), el("th", {}, t("状态")), el("th", {}, t("操作")))),
      tbody,
    ),
  );
}

let lastRuntimeSig = { terms: "", cells: "", changes: "", tasks: "" };

function getActiveSubView() {
  const cur = store.runtimeSubView || "diagnosis";
  return RUNTIME_SUBVIEWS.includes(cur) ? cur : "diagnosis";
}

function syncSubViewVisibility(activeSubView) {
  const isTelemetry = activeSubView === "diagnosis" || activeSubView === "preferences";
  if ($("runtime-view-telemetry")) $("runtime-view-telemetry").hidden = !isTelemetry;
  if ($("runtime-view-live")) $("runtime-view-live").hidden = activeSubView !== "live";
  if ($("runtime-view-logs")) $("runtime-view-logs").hidden = activeSubView !== "logs";
  for (const id of RUNTIME_SUBVIEWS) {
    $(`runtime-subtab-${id}`)?.setAttribute("aria-pressed", String(id === activeSubView));
  }
}

function syncSubbarBadges(st, groups, logState) {
  const evTotal = Number(store.telemetryV2?.query?.hero?.events_total || 0);
  const liveCount = (st.active_terminals ?? 0) + (st.active_tasks ?? 0);
  const diagBadge = $("runtime-subbadge-diagnosis");
  if (diagBadge) {
    diagBadge.hidden = !(evTotal > 0);
    if (evTotal > 0) diagBadge.textContent = formatCompactCount(evTotal);
  }
  const liveBadge = $("runtime-subbadge-live");
  if (liveBadge) {
    const count = liveCount + groups.length;
    liveBadge.textContent = String(count);
    liveBadge.className = liveCount > 0 ? "subtab-badge ok" : "subtab-badge";
  }
  const logsBadge = $("runtime-subbadge-logs");
  if (logsBadge) logsBadge.textContent = String(logState.entries.length);

  const metaWrap = $("runtime-subbar-meta");
  if (metaWrap) {
    const uptime = store.metrics
      ? t("运行 {dur}", { dur: formatDurationMs(store.metrics.uptime_ms) })
      : t("运行 --");
    metaWrap.replaceChildren(
      buildPrivacyBadge(store.telemetryV2?.query || null),
      el("span", { id: "metrics-uptime", class: "pill accent" }, uptime),
    );
  }
}

export function renderRuntimeTab(actions = {}, { fromPoll = false } = {}) {
  const root = $("panel-runtime");
  if (!root) return;
  const st = store.state || {};
  const logState = store.logs;
  const groups = Array.isArray(store.recentChanges) ? store.recentChanges : [];
  const cellSnap = store.runtimeCells || null;
  const activeSubView = getActiveSubView();
  if (activeSubView === "diagnosis" || activeSubView === "preferences") {
    store.telemetryV2.subView = activeSubView;
  }

  const prevRuntimeOpen = Boolean($("obs-runtime-details")?.open);
  const replaceObservatory = (node, restoreOpen) => {
    const wrap = $("observatory-metrics-wrap");
    if (!wrap) return;
    wrap.classList?.remove?.("is-loading");
    wrap.replaceChildren(node);
    if (restoreOpen && $("obs-runtime-details")) {
      $("obs-runtime-details").open = true;
    }
  };

  const buildObservatory = () =>
    buildMetricsSection(store.metrics, {
      v2: store.telemetryV2,
      embedded: true,
      onRefresh: actions.onRefreshMetrics,
      onReset: actions.onResetMetrics,
      onExport: actions.onExportMetrics,
      onQueryChange: (patch, refetch = true) => {
        if (patch && ("window" in patch || "agent" in patch || "verA" in patch || "verB" in patch)) {
          store.telemetryV2.compare = null;
        }
        Object.assign(store.telemetryV2, patch || {});
        if (patch?.subView === "diagnosis" || patch?.subView === "preferences") {
          store.runtimeSubView = patch.subView;
          syncSubViewVisibility(store.runtimeSubView);
        }
        if (refetch && actions.onRefreshMetrics) {
          $("observatory-metrics-wrap")?.classList?.add?.("is-loading");
          actions.onRefreshMetrics({ fromFilter: true });
        } else {
          const liveOpen = Boolean($("obs-runtime-details")?.open);
          replaceObservatory(buildObservatory(), liveOpen);
        }
      },
      onChangeChartMetric: (metric) => {
        store.chartMetric = metric;
        const liveOpen = Boolean($("obs-runtime-details")?.open);
        replaceObservatory(buildObservatory(), liveOpen);
      },
    });

  const termSig = JSON.stringify(st.terminals || []);
  const cellSig = JSON.stringify(cellSnap || null);
  const changeSig = JSON.stringify([Boolean(store.rollbackInFlight), groups]);
  const taskSig = JSON.stringify(st.tasks || []);

  const activeEl = globalThis.document?.activeElement;
  const obsSelectFocused =
    fromPoll &&
    String(activeEl?.tagName || "").toUpperCase() === "SELECT" &&
    String(activeEl?.id || "").startsWith("obs-");

  if (fromPoll && $("runtime-subbar") && $("observatory-metrics-wrap") && $("runtime-terminals-wrap")) {
    syncSubViewVisibility(activeSubView);
    syncSubbarBadges(st, groups, logState);
    if (!obsSelectFocused) {
      replaceObservatory(buildObservatory(), prevRuntimeOpen);
    }
    const termPill = $("runtime-terminals-pill");
    if (termPill) {
      termPill.textContent = t("活跃 {n}", { n: st.active_terminals ?? 0 });
      termPill.className = (st.active_terminals ?? 0) > 0 ? "pill ok" : "pill";
    }
    const taskPill = $("runtime-tasks-pill");
    if (taskPill) {
      taskPill.textContent = t("活跃 {n}", { n: st.active_tasks ?? 0 });
      taskPill.className = (st.active_tasks ?? 0) > 0 ? "pill cyan" : "pill";
    }
    const chgPill = $("runtime-changes-pill");
    if (chgPill) {
      chgPill.textContent = t("{n} 组", { n: groups.length });
      chgPill.className = groups.length > 0 ? "pill accent" : "pill";
    }
    const cellPill = $("runtime-cells-pill");
    if (cellPill) {
      const savedTok = cellSnap?.summary?.total_estimated_tokens_saved ?? 0;
      cellPill.textContent = t("已省 ~{n} tok", { n: savedTok });
      cellPill.className = savedTok > 0 ? "pill ok" : "pill";
    }
    if ($("runtime-rollback-last-btn")) $("runtime-rollback-last-btn").disabled = groups.length === 0 || Boolean(store.rollbackInFlight);
    if ($("log-count-pill")) $("log-count-pill").textContent = t("{n} 行", { n: logState.entries.length });
    if (termSig !== lastRuntimeSig.terms) {
      lastRuntimeSig.terms = termSig;
      $("runtime-terminals-wrap").replaceChildren(buildTerminalsTable(st.terminals || [], actions.onCloseTerminal));
    }
    if ($("runtime-cells-wrap") && cellSig !== lastRuntimeSig.cells) {
      lastRuntimeSig.cells = cellSig;
      $("runtime-cells-wrap").replaceChildren(...buildCellTelemetryBody(cellSnap));
    }
    if ($("runtime-changes-wrap") && changeSig !== lastRuntimeSig.changes) {
      lastRuntimeSig.changes = changeSig;
      $("runtime-changes-wrap").replaceChildren(buildRecentChangesTable(groups, actions.onRollbackChanges));
    }
    if (taskSig !== lastRuntimeSig.tasks) {
      lastRuntimeSig.tasks = taskSig;
      $("runtime-tasks-wrap").replaceChildren(buildTasksTable(st.tasks || [], actions.onCancelTask));
    }
    if (logState.autoFollow && $("log-viewport")) renderLogViewportInto($("log-viewport"));
    return;
  }
  lastRuntimeSig = { terms: termSig, cells: cellSig, changes: changeSig, tasks: taskSig };

  const switchSubView = (nextView) => {
    store.runtimeSubView = nextView;
    if (nextView === "diagnosis" || nextView === "preferences") {
      const prevObsSub = store.telemetryV2.subView;
      store.telemetryV2.subView = nextView;
      syncSubViewVisibility(nextView);
      if (prevObsSub !== nextView) {
        const liveOpen = Boolean($("obs-runtime-details")?.open);
        replaceObservatory(buildObservatory(), liveOpen);
      }
      return;
    }
    syncSubViewVisibility(nextView);
    if (nextView === "logs" && logState.entries.length === 0) {
      actions.onLoadLogs?.({ silent: true });
    }
  };

  const evTotal = Number(store.telemetryV2?.query?.hero?.events_total || 0);
  const liveCount = (st.active_terminals ?? 0) + (st.active_tasks ?? 0);
  const subTabs = el(
    "div",
    "runtime-subtabs",
    el(
      "button",
      { id: "runtime-subtab-diagnosis", type: "button", class: "runtime-subtab", "aria-pressed": String(activeSubView === "diagnosis"), onClick: () => switchSubView("diagnosis") },
      t("遥测诊断"),
      el("span", { id: "runtime-subbadge-diagnosis", class: "subtab-badge", hidden: !(evTotal > 0) }, evTotal > 0 ? formatCompactCount(evTotal) : ""),
    ),
    el(
      "button",
      { id: "runtime-subtab-preferences", type: "button", class: "runtime-subtab", "aria-pressed": String(activeSubView === "preferences"), onClick: () => switchSubView("preferences") },
      t("编排雷达"),
    ),
    el(
      "button",
      { id: "runtime-subtab-live", type: "button", class: "runtime-subtab", "aria-pressed": String(activeSubView === "live"), onClick: () => switchSubView("live") },
      t("进程与变更"),
      el("span", { id: "runtime-subbadge-live", class: liveCount > 0 ? "subtab-badge ok" : "subtab-badge" }, String(liveCount + groups.length)),
    ),
    el(
      "button",
      { id: "runtime-subtab-logs", type: "button", class: "runtime-subtab", "aria-pressed": String(activeSubView === "logs"), onClick: () => switchSubView("logs") },
      t("实时日志"),
      el("span", { id: "runtime-subbadge-logs", class: "subtab-badge" }, String(logState.entries.length)),
    ),
  );

  const uptimeText = store.metrics
    ? t("运行 {dur}", { dur: formatDurationMs(store.metrics.uptime_ms) })
    : t("运行 --");
  const subbar = el(
    "div",
    { id: "runtime-subbar", class: "runtime-subbar" },
    subTabs,
    el(
      "div",
      { id: "runtime-subbar-meta", class: "runtime-subbar-meta" },
      buildPrivacyBadge(store.telemetryV2?.query || null),
      el("span", { id: "metrics-uptime", class: "pill accent" }, uptimeText),
    ),
  );

  const telemetryView = el(
    "div",
    { id: "runtime-view-telemetry", class: "stack", hidden: !(activeSubView === "diagnosis" || activeSubView === "preferences") },
    el("div", { id: "observatory-metrics-wrap" }, buildObservatory()),
  );

  const terminalsCard = sectionCard(
    t("持久进程 / 终端"),
    t("活跃与近期 PTY / 管道子进程，必要时立即终止进程树。"),
    [el("span", { id: "runtime-terminals-pill", class: (st.active_terminals ?? 0) > 0 ? "pill ok" : "pill" }, t("活跃 {n}", { n: st.active_terminals ?? 0 }))],
    [el("div", { id: "runtime-terminals-wrap" }, buildTerminalsTable(st.terminals || [], actions.onCloseTerminal))],
  );

  const tasksCard = sectionCard(
    t("活跃与近期任务"),
    t("仅展示任务元数据与状态，不暴露命令正文或文件内容。"),
    [el("span", { id: "runtime-tasks-pill", class: (st.active_tasks ?? 0) > 0 ? "pill cyan" : "pill" }, t("活跃 {n}", { n: st.active_tasks ?? 0 }))],
    [el("div", { id: "runtime-tasks-wrap" }, buildTasksTable(st.tasks || [], actions.onCancelTask))],
  );

  const savedTokCount = cellSnap?.summary?.total_estimated_tokens_saved ?? 0;
  const cellsCard = sectionCard(
    t("Code Mode Cell 压缩与省 Token 遥测"),
    t("追踪最近 100 条代码沙箱 Cell 的内部工具扇出与返回压缩比。"),
    [el("span", { id: "runtime-cells-pill", class: savedTokCount > 0 ? "pill ok" : "pill" }, t("已省 ~{n} tok", { n: savedTokCount }))],
    [el("div", { id: "runtime-cells-wrap" }, ...buildCellTelemetryBody(cellSnap))],
  );

  const rollbackLastBtn = button(t("一键回退上一轮"), "danger danger-quiet btn-sm", async () => {
    const latest = Array.isArray(store.recentChanges) ? store.recentChanges[0] : null;
    if (!latest) return;
    const ok = await confirmAction({
      title: t("一键回退上一轮 ({id})", { id: latest.group_id || "latest" }),
      message: t("将按逆序恢复上一轮涉及的 {n} 个文件，若已被外部修改则自动中止。确定继续？", { n: (latest.files || []).length || 1 }),
      confirmLabel: t("确认回退"),
      danger: true,
    });
    if (ok) actions.onRollbackChanges?.({ last: true });
  }, { id: "runtime-rollback-last-btn", disabled: groups.length === 0 || Boolean(store.rollbackInFlight) });

  const changesCard = sectionCard(
    t("最近文件变更 / 一键回退"),
    t("按 Cell 轮次分组展示近期可恢复的写入与编辑记录，支持逆序安全回退。"),
    [el("span", { id: "runtime-changes-pill", class: groups.length > 0 ? "pill accent" : "pill" }, t("{n} 组", { n: groups.length })), rollbackLastBtn],
    [el("div", { id: "runtime-changes-wrap" }, buildRecentChangesTable(groups, actions.onRollbackChanges))],
  );

  const liveView = el(
    "div",
    { id: "runtime-view-live", class: "runtime-view-stack", hidden: activeSubView !== "live" },
    el("div", "grid-2", terminalsCard, tasksCard),
    cellsCard,
    changesCard,
  );

  const logsCard = el(
    "div",
    "log-console-card",
    ...buildLogViewerBody(actions),
  );

  const logsView = el(
    "div",
    { id: "runtime-view-logs", class: "runtime-view-logs", hidden: activeSubView !== "logs" },
    logsCard,
  );

  root.replaceChildren(subbar, telemetryView, liveView, logsView);
  if (prevRuntimeOpen && $("obs-runtime-details")) {
    $("obs-runtime-details").open = true;
  }
}
