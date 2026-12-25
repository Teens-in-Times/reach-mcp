// Tab 4: Runtime & Logs — Persistent terminals, active/recent tasks, and read-only log viewer.
import { $, button, copyText, el, emptyBox, pill, sectionCard } from "./dom.js";
import { store } from "./state.js";

const LOG_TARGETS = [
  { id: "core", label: "Core 日志" },
  { id: "connect", label: "Connect 日志" },
  { id: "audit", label: "Audit 审计日志" },
];

function buildTerminalsTable(terminals, onClose) {
  if (!terminals || terminals.length === 0) return emptyBox("暂无活跃或近期持久终端。");
  const tbody = el("tbody");
  for (const t of terminals) {
    const active = t.state === "running";
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("code", "small", t.id || t.terminal_id || "--")),
        el("td", {}, t.program || "--"),
        el("td", {}, t.owner || "--"),
        el("td", {}, pill(t.pty ? "PTY" : "Pipe")),
        el("td", {}, pill(t.state || "--", active ? "ok" : "")),
        el("td", {}, t.pid != null ? String(t.pid) : "--"),
        el("td", {}, active ? button("关闭", "danger", () => onClose?.(t.id || t.terminal_id)) : el("span", "muted small", "--")),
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
        el("tr", {}, el("th", {}, "ID"), el("th", {}, "程序"), el("th", {}, "Owner"), el("th", {}, "模式"), el("th", {}, "状态"), el("th", {}, "PID"), el("th", {}, "操作")),
      ),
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
        el("td", {}, pill(t.state || "--", tone)),
        el("td", {}, cancellable ? button("取消", "danger", () => onCancel?.(t.id)) : el("span", "muted small", "--")),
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

  // On 5s poll ticks, update only live terminal/task tables so log filter focus and viewport scroll stay intact.
  if (fromPoll && $("runtime-terminals-wrap") && $("runtime-tasks-wrap")) {
    if ($("runtime-terminals-pill")) $("runtime-terminals-pill").textContent = `活跃 ${st.active_terminals ?? 0}`;
    if ($("runtime-tasks-pill")) $("runtime-tasks-pill").textContent = `活跃 ${st.active_tasks ?? 0}`;
    $("runtime-terminals-wrap").replaceChildren(buildTerminalsTable(st.terminals || [], actions.onCloseTerminal));
    $("runtime-tasks-wrap").replaceChildren(buildTasksTable(st.tasks || [], actions.onCancelTask));
    return;
  }

  const terminalsCard = sectionCard(
    "持久进程 / 终端",
    "查看活跃与近期 PTY / 管道子进程，必要时立即终止进程树。",
    [el("span", { id: "runtime-terminals-pill", class: "pill" }, `活跃 ${st.active_terminals ?? 0}`)],
    [el("div", { id: "runtime-terminals-wrap" }, buildTerminalsTable(st.terminals || [], actions.onCloseTerminal))],
  );

  const tasksCard = sectionCard(
    "活跃与近期任务",
    "仅展示任务元数据与状态，不暴露命令正文或文件内容。",
    [el("span", { id: "runtime-tasks-pill", class: "pill" }, `活跃 ${st.active_tasks ?? 0}`)],
    [el("div", { id: "runtime-tasks-wrap" }, buildTasksTable(st.tasks || [], actions.onCancelTask))],
  );

  const targetBtns = LOG_TARGETS.map((item) =>
    el(
      "button",
      {
        type: "button",
        class: "seg-btn",
        "data-log-target": item.id,
        "aria-pressed": String(logState.target === item.id),
        onClick: () => {
          logState.target = item.id;
          actions.onLoadLogs?.();
        },
      },
      item.label,
    ),
  );

  const linesSelect = el(
    "select",
    {
      id: "log-lines-select",
      onChange: (e) => {
        logState.lines = Number(e.target.value || 200);
        actions.onLoadLogs?.();
      },
    },
    ...[100, 200, 500].map((n) => el("option", { value: String(n), selected: logState.lines === n }, `${n} 行`)),
  );

  const filterInput = el("input", {
    id: "log-filter-input",
    type: "search",
    value: logState.q || "",
    placeholder: "按关键字过滤...",
    onInput: (e) => {
      logState.q = e.target.value;
    },
    onKeydown: (e) => {
      if (e.key === "Enter") actions.onLoadLogs?.();
    },
  });

  const viewport = el(
    "pre",
    { id: "log-viewport", class: "log-viewport" },
    logState.entries.length > 0 ? logState.entries.join("\n") : "（暂无匹配日志）",
  );

  const toolbar = el(
    "div",
    "log-toolbar",
    el("div", "seg-bar", ...targetBtns),
    el(
      "div",
      "log-controls",
      linesSelect,
      filterInput,
      button("刷新日志", "primary", () => actions.onLoadLogs?.(), { id: "log-refresh-btn" }),
      button("复制", "quiet", () => copyText(logState.entries.join("\n"), "已复制当前日志")),
      button("滚到底部", "quiet", () => {
        viewport.scrollTop = viewport.scrollHeight;
      }),
    ),
  );

  const logsCard = sectionCard(
    "只读日志查看器",
    "支持 Core / Connect / Audit 审计日志尾部查询（最多 500 行 / 128 KiB）。",
    [el("span", { id: "log-count-pill", class: "pill" }, `${logState.entries.length} 行`)],
    [toolbar, viewport],
  );

  root.replaceChildren(terminalsCard, tasksCard, logsCard);
}
