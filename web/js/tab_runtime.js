// Tab 4: Runtime & Logs — Persistent terminals, active/recent tasks, and enhanced terminal-grade log viewer.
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

  // On 5s poll ticks, update only live terminal/task tables (and log viewport if autoFollow is on) without touching filter focus/scroll.
  if (fromPoll && $("runtime-terminals-wrap") && $("runtime-tasks-wrap")) {
    if ($("runtime-terminals-pill")) $("runtime-terminals-pill").textContent = `活跃 ${st.active_terminals ?? 0}`;
    if ($("runtime-tasks-pill")) $("runtime-tasks-pill").textContent = `活跃 ${st.active_tasks ?? 0}`;
    $("runtime-terminals-wrap").replaceChildren(buildTerminalsTable(st.terminals || [], actions.onCloseTerminal));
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

  root.replaceChildren(terminalsCard, tasksCard, logsCard);
}
