// Tab 4: Runtime & Logs — Persistent terminals, recent file changes rollback, active/recent tasks, and log viewer.
import { $, button, confirmAction, el, emptyBox, pill, pillDot, sectionCard } from "./dom.js";
import { buildLogViewerBody, renderLogViewportInto } from "./log_viewer.js";
import { store } from "./state.js";

function buildTerminalsTable(terminals, onClose) {
  if (!terminals || terminals.length === 0) return emptyBox("暂无活跃或近期持久终端。");
  const tbody = el("tbody");
  for (const t of terminals) {
    const active = t.state === "running";
    const tid = t.id || t.terminal_id || "--";
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", "small", tid)),
        el("td", {}, t.program || "--"),
        el("td", {}, t.owner || "--"),
        el("td", {}, pill(t.pty ? "PTY" : "Pipe", t.pty ? "accent" : "")),
        el("td", {}, pillDot(t.state || "--", active ? "ok" : "", active)),
        el("td", "num", t.pid != null ? String(t.pid) : "--"),
        el(
          "td",
          {},
          active
            ? button("关闭", "danger btn-sm", async () => {
                const ok = await confirmAction({
                  title: `关闭持久终端 ${tid}`,
                  message: `将立即终止进程树（${t.program || "process"} · PID ${t.pid ?? "--"}），确定继续？`,
                  confirmLabel: "强制关闭",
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
      el("thead", {}, el("tr", {}, el("th", {}, "ID"), el("th", {}, "程序"), el("th", {}, "Owner"), el("th", {}, "模式"), el("th", {}, "状态"), el("th", {}, "PID"), el("th", {}, "操作"))),
      tbody,
    ),
  );
}

function buildRecentChangesTable(groups, onRollback) {
  if (!groups || groups.length === 0) return emptyBox("暂无可回退的近期文件变更。");
  const tbody = el("tbody");
  for (const g of groups) {
    const files = Array.isArray(g.files) ? g.files : [];
    const fileLabel = files.length <= 2 ? files.join(", ") : `${files.slice(0, 2).join(", ")} 等 ${files.length} 个文件`;
    const rbBtn = button("回退", "danger btn-sm", async () => {
      const ok = await confirmAction({
        title: `回退变更组 ${g.group_id || "--"}`,
        message: `将按逆序恢复 ${files.length || 1} 个文件（${fileLabel}）至变更前镜像，若文件已被外部修改则会安全拒绝。确定继续？`,
        confirmLabel: "确认回退",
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
      el("thead", {}, el("tr", {}, el("th", {}, "分组 / Cell"), el("th", {}, "Owner"), el("th", {}, "操作类型"), el("th", {}, "涉及文件"), el("th", {}, "提交数"), el("th", {}, "回退"))),
      tbody,
    ),
  );
}

function buildTasksTable(tasks, onCancel) {
  if (!tasks || tasks.length === 0) return emptyBox("暂无近期任务记录。");
  const tbody = el("tbody");
  for (const t of tasks) {
    const cancellable = t.state === "running" || t.state === "queued";
    const tone = t.state === "running" ? "warn" : t.state === "completed" ? "ok" : t.state === "failed" ? "err" : "";
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", "small", t.id || "--")),
        el("td", {}, t.kind || t.operation || "--"),
        el("td", {}, t.owner || "--"),
        el("td", {}, pillDot(t.state || "--", tone, t.state === "running")),
        el(
          "td",
          {},
          cancellable
            ? button("取消", "danger btn-sm", async () => {
                const ok = await confirmAction({
                  title: `取消任务 ${t.id || "--"}`,
                  message: "确定向该运行中或排队中的任务发送取消信号？",
                  confirmLabel: "取消任务",
                  danger: true,
                });
                if (ok) onCancel?.(t.id);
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
      el("thead", {}, el("tr", {}, el("th", {}, "任务 ID"), el("th", {}, "类型"), el("th", {}, "Owner"), el("th", {}, "状态"), el("th", {}, "操作"))),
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

  if (fromPoll && $("runtime-terminals-wrap") && $("runtime-tasks-wrap")) {
    if ($("runtime-terminals-pill")) $("runtime-terminals-pill").textContent = `活跃 ${st.active_terminals ?? 0}`;
    if ($("runtime-tasks-pill")) $("runtime-tasks-pill").textContent = `活跃 ${st.active_tasks ?? 0}`;
    if ($("runtime-changes-pill")) $("runtime-changes-pill").textContent = `${groups.length} 组`;
    if ($("runtime-rollback-last-btn")) $("runtime-rollback-last-btn").disabled = groups.length === 0 || Boolean(store.rollbackInFlight);
    $("runtime-terminals-wrap").replaceChildren(buildTerminalsTable(st.terminals || [], actions.onCloseTerminal));
    if ($("runtime-changes-wrap")) $("runtime-changes-wrap").replaceChildren(buildRecentChangesTable(groups, actions.onRollbackChanges));
    $("runtime-tasks-wrap").replaceChildren(buildTasksTable(st.tasks || [], actions.onCancelTask));
    if (logState.autoFollow && $("log-viewport")) renderLogViewportInto($("log-viewport"));
    return;
  }

  const terminalsCard = sectionCard(
    "持久进程 / 终端",
    "查看活跃与近期 PTY / 管道子进程，必要时立即终止进程树。",
    [el("span", { id: "runtime-terminals-pill", class: "pill ok" }, `活跃 ${st.active_terminals ?? 0}`)],
    [el("div", { id: "runtime-terminals-wrap" }, buildTerminalsTable(st.terminals || [], actions.onCloseTerminal))],
  );

  const rollbackLastBtn = button("一键回退上一轮", "danger btn-sm", async () => {
    const latest = Array.isArray(store.recentChanges) ? store.recentChanges[0] : null;
    if (!latest) return;
    const ok = await confirmAction({
      title: `一键回退上一轮 (${latest.group_id || "latest"})`,
      message: `将按逆序恢复上一轮涉及的 ${(latest.files || []).length || 1} 个文件，若已被外部修改则自动中止。确定继续？`,
      confirmLabel: "确认回退",
      danger: true,
    });
    if (ok) actions.onRollbackChanges?.({ last: true });
  });
  rollbackLastBtn.id = "runtime-rollback-last-btn";
  rollbackLastBtn.disabled = groups.length === 0 || Boolean(store.rollbackInFlight);

  const changesCard = sectionCard(
    "最近文件变更 / 一键回退",
    "按 Code Mode Cell 分组展示近期可恢复的文件写入/编辑记录，支持逆序安全回退。",
    [el("span", { id: "runtime-changes-pill", class: "pill accent" }, `${groups.length} 组`), rollbackLastBtn],
    [el("div", { id: "runtime-changes-wrap" }, buildRecentChangesTable(groups, actions.onRollbackChanges))],
  );

  const tasksCard = sectionCard(
    "活跃与近期任务",
    "仅展示任务元数据与状态，不暴露命令正文或文件内容。",
    [el("span", { id: "runtime-tasks-pill", class: "pill cyan" }, `活跃 ${st.active_tasks ?? 0}`)],
    [el("div", { id: "runtime-tasks-wrap" }, buildTasksTable(st.tasks || [], actions.onCancelTask))],
  );

  const logsCard = sectionCard(
    "终端级日志查看器",
    "支持 Core / Connect / Audit 审计日志尾部查询（最多 500 行 / 128 KiB），支持级别着色、实时过滤、结构化审计与导出。",
    [el("span", { id: "log-count-pill", class: "pill accent" }, `${logState.entries.length} 行`)],
    buildLogViewerBody({
      ...actions,
      onReRenderRuntime: () => renderRuntimeTab(actions),
    }),
  );

  root.replaceChildren(terminalsCard, changesCard, tasksCard, logsCard);
}
