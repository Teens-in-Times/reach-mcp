// Enhanced terminal-grade Log Viewer: window chrome, level colors, line numbers, Audit JSON cards, highlight & export.
import { $, button, copyText, downloadText, el, pill } from "./dom.js";
import { store } from "./state.js";

const LOG_TARGETS = [
  { id: "core", label: "Core 日志" },
  { id: "connect", label: "Connect 日志" },
  { id: "audit", label: "Audit 审计日志" },
];

const LOG_LEVELS = [
  { id: "all", label: "全部" },
  { id: "err", label: "ERROR" },
  { id: "warn", label: "WARN" },
  { id: "info", label: "INFO" },
];

function detectLevel(line) {
  const s = String(line || "");
  if (/\b(ERROR|FATAL|PANIC)\b/i.test(s)) return "err";
  if (/\bWARN(ING)?\b/i.test(s)) return "warn";
  if (/\b(DEBUG|TRACE)\b/i.test(s)) return "debug";
  if (/\bINFO\b/i.test(s)) return "info";
  return "";
}

function appendHighlighted(container, text, query) {
  const str = String(text || "");
  const q = String(query || "").trim();
  if (!q) {
    container.append(globalThis.document.createTextNode(str));
    return;
  }
  const lower = str.toLowerCase();
  const needle = q.toLowerCase();
  let pos = 0;
  let idx = lower.indexOf(needle, pos);
  while (idx !== -1) {
    if (idx > pos) container.append(globalThis.document.createTextNode(str.slice(pos, idx)));
    container.append(el("mark", "log-hit", str.slice(idx, idx + needle.length)));
    pos = idx + needle.length;
    idx = lower.indexOf(needle, pos);
  }
  if (pos < str.length) container.append(globalThis.document.createTextNode(str.slice(pos)));
}

function formatAuditEntry(line, query) {
  let obj = null;
  try { obj = JSON.parse(line); } catch { return null; }
  if (!obj || typeof obj !== "object" || Array.isArray(obj)) return null;
  const ts = obj.ts || obj.timestamp || obj.time || "";
  const action = obj.action || obj.event || obj.op || obj.kind || "audit";
  const principal = obj.principal || obj.actor || obj.client || "";
  const outcome = obj.outcome || obj.status || (obj.ok === false ? "denied" : obj.ok === true ? "ok" : "");
  const tone = /err|fail|deny|denied|reject/i.test(String(outcome)) ? "err" : outcome ? "ok" : "";
  const rest = {};
  for (const [k, v] of Object.entries(obj)) {
    if (!["ts", "timestamp", "time", "action", "event", "op", "kind", "principal", "actor", "client", "outcome", "status", "ok"].includes(k)) {
      rest[k] = v;
    }
  }
  const detailText = Object.keys(rest).length > 0 ? JSON.stringify(rest) : "";
  const detailSpan = el("span", "audit-detail");
  appendHighlighted(detailSpan, detailText, query);
  const actionSpan = el("span", "audit-action");
  appendHighlighted(actionSpan, String(action), query);

  return el(
    "div",
    "audit-row",
    ts ? el("span", "audit-ts", String(ts)) : null,
    actionSpan,
    principal ? el("span", "audit-principal", String(principal)) : null,
    outcome ? pill(String(outcome), tone) : null,
    detailText ? detailSpan : null,
  );
}

function getVisibleEntries(logState) {
  const raw = Array.isArray(logState.entries) ? logState.entries : [];
  const q = String(logState.q || "").trim().toLowerCase();
  const lvl = logState.level || "all";
  const isAudit = logState.target === "audit";

  const out = [];
  for (let i = 0; i < raw.length; i += 1) {
    const line = String(raw[i] ?? "");
    if (q && !line.toLowerCase().includes(q)) continue;
    const detected = isAudit ? "" : detectLevel(line);
    if (!isAudit && lvl !== "all" && detected !== lvl) continue;
    out.push({ lineNo: i + 1, text: line, level: detected });
  }
  return out;
}

export function renderLogViewportInto(viewport) {
  if (!viewport) return;
  const logState = store.logs;
  const rows = getVisibleEntries(logState);
  const countPill = $("log-count-pill");
  if (countPill) {
    const total = (logState.entries || []).length;
    countPill.textContent = rows.length === total ? `${total} 行` : `${rows.length} / ${total} 行`;
  }
  if (rows.length === 0) {
    viewport.replaceChildren(el("div", "log-empty", "（暂无匹配日志）"));
    return;
  }

  const useAudit = logState.target === "audit" && logState.structuredAudit !== false;
  const nodes = [];
  for (const r of rows) {
    if (useAudit) {
      const card = formatAuditEntry(r.text, logState.q);
      if (card) { nodes.push(card); continue; }
    }
    const textWrap = el("span", "log-text");
    if (r.level) textWrap.append(el("span", `log-lvl-tag ${r.level}`, r.level.toUpperCase()));
    appendHighlighted(textWrap, r.text, logState.q);
    nodes.push(
      el(
        "div",
        r.level ? `log-row lvl-${r.level}` : "log-row",
        el("span", "log-lineno", String(r.lineNo)),
        textWrap,
      ),
    );
  }
  viewport.replaceChildren(...nodes);
  if (logState.autoFollow) {
    viewport.scrollTop = viewport.scrollHeight;
  }
}

export function buildLogViewerBody(actions = {}) {
  const logState = store.logs;
  const isAudit = logState.target === "audit";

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
          logState.level = "all";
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
    placeholder: "过滤日志（回车查后端）",
    onInput: (e) => {
      logState.q = e.target.value;
      renderLogViewportInto($("log-viewport"));
    },
    onKeydown: (e) => { if (e.key === "Enter") actions.onLoadLogs?.(); },
  });

  const viewport = el("div", { id: "log-viewport", class: "log-viewport", role: "log", "aria-live": "off" });
  renderLogViewportInto(viewport);

  const subLeft = isAudit
    ? el(
        "div",
        "seg-bar",
        el("button", {
          type: "button", class: "seg-btn", "aria-pressed": String(logState.structuredAudit),
          onClick: () => { logState.structuredAudit = true; actions.onReRenderRuntime?.(); },
        }, "结构化视图"),
        el("button", {
          type: "button", class: "seg-btn", "aria-pressed": String(!logState.structuredAudit),
          onClick: () => { logState.structuredAudit = false; actions.onReRenderRuntime?.(); },
        }, "原始 JSONL"),
      )
    : el(
        "div",
        "seg-bar",
        ...LOG_LEVELS.map((lvl) =>
          el("button", {
            type: "button", class: "seg-btn", "aria-pressed": String((logState.level || "all") === lvl.id),
            onClick: () => { logState.level = lvl.id; actions.onReRenderRuntime?.(); },
          }, lvl.label),
        ),
      );

  const followBtn = el(
    "button",
    {
      id: "log-autofollow-btn",
      type: "button",
      class: "toggle-chip",
      "aria-pressed": String(Boolean(logState.autoFollow)),
      onClick: () => {
        logState.autoFollow = !logState.autoFollow;
        followBtn.setAttribute("aria-pressed", String(logState.autoFollow));
        if (logState.autoFollow) {
          viewport.scrollTop = viewport.scrollHeight;
          actions.onLoadLogs?.({ silent: true });
        }
      },
    },
    el("span", logState.autoFollow ? "dot pulse" : "dot"),
    "自动跟随",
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
      button("刷新", "primary btn-sm", () => actions.onLoadLogs?.(), { id: "log-refresh-btn", iconName: "refresh" }),
      button("复制", "quiet btn-sm", () => copyText(getVisibleEntries(logState).map((r) => r.text).join("\n"), "已复制可见日志"), { iconName: "copy" }),
      button("导出", "quiet btn-sm", () => {
        const ext = logState.target === "audit" ? "jsonl" : "log";
        downloadText(`reach-${logState.target}.${ext}`, getVisibleEntries(logState).map((r) => r.text).join("\n"));
      }, { iconName: "download" }),
      button("到底部", "quiet btn-sm", () => { viewport.scrollTop = viewport.scrollHeight; }, { iconName: "arrowDown" }),
    ),
  );

  const streamExt = isAudit ? "audit.jsonl" : `${logState.target}.log`;
  const termFrame = el(
    "div",
    "term-frame",
    el(
      "div",
      "term-titlebar",
      el("span", "term-dots", el("span", "term-dot r"), el("span", "term-dot y"), el("span", "term-dot g")),
      el("span", {}, `reach://state/${streamExt}`),
      el("span", {}, `tail -n ${logState.lines || 200}`),
    ),
    viewport,
  );

  return [toolbar, el("div", "log-subbar", subLeft, followBtn), termFrame];
}
