// Tab 4: Runtime & Logs — Persistent terminals, Code Mode cell telemetry, file rollback, tasks, and log viewer.
import { $, button, confirmAction, el, emptyBox, pill, pillDot, sectionCard } from "./dom.js";
import { t } from "./i18n.js";
import { buildLogViewerBody, renderLogViewportInto } from "./log_viewer.js";
import { formatBytes, formatDurationMs, formatPercent, store } from "./state.js";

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
    return [emptyBox(t("暂无已完成的代码沙箱 Cell 遥测记录。"))];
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
    return [kpiGrid, emptyBox(t("暂无已完成的代码沙箱 Cell 遥测记录。"))];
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
  if (!terminals || terminals.length === 0) return emptyBox(t("暂无活跃或近期持久终端。"));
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
  if (!groups || groups.length === 0) return emptyBox(t("暂无可回退的近期文件变更。"));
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
  if (!tasks || tasks.length === 0) return emptyBox(t("暂无近期任务记录。"));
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

export function renderRuntimeTab(actions = {}, { fromPoll = false } = {}) {
  const root = $("panel-runtime");
  if (!root) return;
  const st = store.state || {};
  const logState = store.logs;
  const groups = Array.isArray(store.recentChanges) ? store.recentChanges : [];
  const cellSnap = store.runtimeCells || null;

  if (fromPoll && $("runtime-terminals-wrap") && $("runtime-tasks-wrap")) {
    if ($("runtime-terminals-pill")) $("runtime-terminals-pill").textContent = t("活跃 {n}", { n: st.active_terminals ?? 0 });
    if ($("runtime-tasks-pill")) $("runtime-tasks-pill").textContent = t("活跃 {n}", { n: st.active_tasks ?? 0 });
    if ($("runtime-changes-pill")) $("runtime-changes-pill").textContent = t("{n} 组", { n: groups.length });
    if ($("runtime-cells-pill")) $("runtime-cells-pill").textContent = t("已省 ~{n} tok", { n: cellSnap?.summary?.total_estimated_tokens_saved ?? 0 });
    if ($("runtime-rollback-last-btn")) $("runtime-rollback-last-btn").disabled = groups.length === 0 || Boolean(store.rollbackInFlight);
    $("runtime-terminals-wrap").replaceChildren(buildTerminalsTable(st.terminals || [], actions.onCloseTerminal));
    if ($("runtime-cells-wrap")) $("runtime-cells-wrap").replaceChildren(...buildCellTelemetryBody(cellSnap));
    if ($("runtime-changes-wrap")) $("runtime-changes-wrap").replaceChildren(buildRecentChangesTable(groups, actions.onRollbackChanges));
    $("runtime-tasks-wrap").replaceChildren(buildTasksTable(st.tasks || [], actions.onCancelTask));
    if (logState.autoFollow && $("log-viewport")) renderLogViewportInto($("log-viewport"));
    return;
  }

  const cellsCard = sectionCard(
    t("Code Mode Cell 压缩与省 Token 遥测"),
    t("实时追踪每个代码沙箱 Cell 的内部工具扇出、原始中间字节与最终返回压缩比（纯内存 100 条环形缓存）。"),
    [el("span", { id: "runtime-cells-pill", class: "pill ok" }, t("已省 ~{n} tok", { n: cellSnap?.summary?.total_estimated_tokens_saved ?? 0 }))],
    [el("div", { id: "runtime-cells-wrap" }, ...buildCellTelemetryBody(cellSnap))],
  );

  const terminalsCard = sectionCard(
    t("持久进程 / 终端"),
    t("查看活跃与近期 PTY / 管道子进程，必要时立即终止进程树。"),
    [el("span", { id: "runtime-terminals-pill", class: "pill ok" }, t("活跃 {n}", { n: st.active_terminals ?? 0 }))],
    [el("div", { id: "runtime-terminals-wrap" }, buildTerminalsTable(st.terminals || [], actions.onCloseTerminal))],
  );

  const rollbackLastBtn = button(t("一键回退上一轮"), "danger btn-sm", async () => {
    const latest = Array.isArray(store.recentChanges) ? store.recentChanges[0] : null;
    if (!latest) return;
    const ok = await confirmAction({
      title: t("一键回退上一轮 ({id})", { id: latest.group_id || "latest" }),
      message: t("将按逆序恢复上一轮涉及的 {n} 个文件，若已被外部修改则自动中止。确定继续？", { n: (latest.files || []).length || 1 }),
      confirmLabel: t("确认回退"),
      danger: true,
    });
    if (ok) actions.onRollbackChanges?.({ last: true });
  });
  rollbackLastBtn.id = "runtime-rollback-last-btn";
  rollbackLastBtn.disabled = groups.length === 0 || Boolean(store.rollbackInFlight);

  const changesCard = sectionCard(
    t("最近文件变更 / 一键回退"),
    t("按 Code Mode Cell 分组展示近期可恢复的文件写入/编辑记录，支持逆序安全回退。"),
    [el("span", { id: "runtime-changes-pill", class: "pill accent" }, t("{n} 组", { n: groups.length })), rollbackLastBtn],
    [el("div", { id: "runtime-changes-wrap" }, buildRecentChangesTable(groups, actions.onRollbackChanges))],
  );

  const tasksCard = sectionCard(
    t("活跃与近期任务"),
    t("仅展示任务元数据与状态，不暴露命令正文或文件内容。"),
    [el("span", { id: "runtime-tasks-pill", class: "pill cyan" }, t("活跃 {n}", { n: st.active_tasks ?? 0 }))],
    [el("div", { id: "runtime-tasks-wrap" }, buildTasksTable(st.tasks || [], actions.onCancelTask))],
  );

  const logsCard = sectionCard(
    t("终端级日志查看器"),
    t("支持 Core / Connect / Audit 审计日志尾部查询（最多 500 行 / 128 KiB），支持级别着色、实时过滤、结构化审计与导出。"),
    [el("span", { id: "log-count-pill", class: "pill accent" }, t("{n} 行", { n: logState.entries.length }))],
    buildLogViewerBody(actions),
  );

  root.replaceChildren(terminalsCard, cellsCard, changesCard, tasksCard, logsCard);
}
