// Tab 3: Connect — Live endpoint status, lifecycle controls, visual connect.json list, and Keygen panel.
import {
  defaultEndpointTemplate,
  openEndpointModal,
  removeEndpointFromConfig,
  upsertEndpointInConfig,
} from "./connect_editor.js";
import { $, button, copyText, el, emptyBox, pill, sectionCard, showToast } from "./dom.js";
import { store } from "./state.js";

export { defaultEndpointTemplate, removeEndpointFromConfig, upsertEndpointInConfig };

function stateTone(state) {
  if (state === "connected" || state === "listening") return "ok";
  if (state === "connecting" || state === "reconnecting") return "warn";
  if (state === "error" || state === "failed") return "err";
  return "";
}

function renderStatusTable(snap) {
  if (!snap || !Array.isArray(snap.endpoints) || snap.endpoints.length === 0) {
    return emptyBox("当前没有活跃的连接器端点快照。");
  }
  const tbody = el("tbody");
  for (const ep of snap.endpoints) {
    tbody.append(
      el(
        "tr",
        {},
        el("td", {}, el("strong", {}, ep.name || "--")),
        el("td", {}, pill(ep.kind || "--")),
        el("td", {}, pill(ep.state || "--", stateTone(ep.state))),
        el("td", {}, el("code", "small", ep.detail || snap.target || "--")),
        el("td", {}, String(ep.reconnects ?? 0)),
        el("td", {}, snap.stale ? pill(`过期 ${snap.age_secs}s`, "warn") : pill("实时", "ok")),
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
        el(
          "tr",
          {},
          el("th", {}, "名称"),
          el("th", {}, "类型"),
          el("th", {}, "状态"),
          el("th", {}, "地址 / 详情"),
          el("th", {}, "重连次数"),
          el("th", {}, "新鲜度"),
        ),
      ),
      tbody,
    ),
  );
}

function buildKeygenSection(actions, binAvail) {
  let kind = "ed25519";
  const resultBox = el("div", { id: "keygen-result", class: "keygen-result", hidden: true });
  const nameInput = el("input", { id: "keygen-name", placeholder: "node-1", maxlength: "48" });
  const sanInput = el("input", { id: "keygen-san", placeholder: "node-1.reach.internal" });
  const daysInput = el("input", { id: "keygen-days", type: "number", value: "3650", min: "1", max: "36500" });
  const forceInput = el("input", { id: "keygen-force", type: "checkbox" });
  const sanWrap = el("div", { class: "field", hidden: true }, el("label", { for: "keygen-san" }, "SAN 域名"), sanInput);
  const daysWrap = el("div", { class: "field", hidden: true }, el("label", { for: "keygen-days" }, "有效天数"), daysInput);

  const segBtns = [
    { id: "ed25519", label: "Ed25519 密钥对" },
    { id: "self_signed", label: "Self-Signed X.509 证书" },
  ].map((item) =>
    el(
      "button",
      {
        type: "button",
        class: "seg-btn",
        "aria-pressed": String(item.id === kind),
        onClick: () => {
          kind = item.id;
          for (const b of segBtns) b.setAttribute("aria-pressed", String(b.textContent === item.label));
          sanWrap.hidden = kind !== "self_signed";
          daysWrap.hidden = kind !== "self_signed";
        },
      },
      item.label,
    ),
  );

  const runBtn = button(
    "生成密钥 / 证书",
    "primary",
    async () => {
      try {
        const body = { kind, name: nameInput.value.trim(), force: forceInput.checked };
        if (kind === "self_signed") {
          body.san = sanInput.value.trim();
          body.days = Number(daysInput.value || 3650);
        }
        const res = await actions.onKeygen?.(body);
        if (!res) return;
        const copyVal = res.tenants_snippet || res.spki_sha256 || "";
        resultBox.replaceChildren(
          el(
            "div",
            "section-heading",
            el("strong", {}, `已生成 ${res.kind} (${res.name})`),
            copyVal ? button("一键复制摘要", "primary", () => copyText(copyVal)) : null,
          ),
          el("pre", "code-block", JSON.stringify(res, null, 2)),
        );
        resultBox.hidden = false;
      } catch (err) {
        showToast(err.message || "生成失败");
      }
    },
    { id: "keygen-submit-btn", disabled: !binAvail },
  );

  return sectionCard(
    "密钥与自签名证书生成 (Keygen)",
    "密钥仅写入 <REACH_HOME>/keys/，HTTP 响应绝不回显私钥内容。",
    [el("div", "seg-bar", ...segBtns)],
    [
      el(
        "div",
        "form-grid",
        el("div", "field", el("label", { for: "keygen-name" }, "名称标识 ([a-zA-Z0-9][a-zA-Z0-9_-]{0,47})"), nameInput),
        sanWrap,
        daysWrap,
        el("div", "field", el("label", "checkbox-row", forceInput, el("span", {}, "允许覆盖已有同名文件 (force)"))),
      ),
      el("div", "dialog-foot", runBtn),
      resultBox,
    ],
  );
}

export function renderConnectTab(actions = {}, { fromPoll = false } = {}) {
  const root = $("panel-connect");
  if (!root) return;
  const cd = store.connectData || {};
  const binAvail = Boolean(cd.binary_available ?? store.state?.connect_binary_available);
  const snap = store.state?.connect || cd.status || null;

  // On 5s poll ticks, update only the live status table in place so keygen inputs/results and accordions stay intact.
  if (fromPoll && $("connect-status-table-wrap")) {
    $("connect-status-table-wrap").replaceChildren(renderStatusTable(snap));
    return;
  }

  const cfg = cd.config || { target: store.state?.listen || "127.0.0.1:42373", endpoints: [] };
  const endpoints = Array.isArray(cfg.endpoints) ? cfg.endpoints : [];

  const statusCard = sectionCard(
    "连接器隧道状态",
    binAvail ? "管理 reach-connect 进程并实时查看各隧道端点状态。" : "未检测到 reach-connect 可执行文件（已禁用写入与启停）。",
    [
      button("启动", "primary", () => actions.onConnectAction?.("start"), { disabled: !binAvail }),
      button("重启", "quiet", () => actions.onConnectAction?.("restart"), { disabled: !binAvail }),
      button("停止", "danger", () => actions.onConnectAction?.("stop"), { disabled: !binAvail }),
    ],
    [el("div", { id: "connect-status-table-wrap" }, renderStatusTable(snap))],
  );

  const saveConfig = async (nextCfg) => {
    try {
      await actions.onSaveConnectConfig?.(nextCfg);
      showToast("connect.json 已校验并保存");
    } catch (err) {
      showToast(err.message || "保存 connect.json 失败");
    }
  };

  const epRows =
    endpoints.length === 0
      ? [emptyBox("connect.json 中暂无端点。点击“添加端点”创建 ssh / tls / relay / proxy 隧道。")]
      : endpoints.map((ep, idx) =>
          el(
            "div",
            "row-card",
            el(
              "div",
              "row-main",
              el("div", "row-title", el("span", {}, ep.name || `endpoint-${idx}`), pill(ep.kind || "unknown")),
              el("div", "row-meta", el("code", "small", JSON.stringify(ep))),
            ),
            el(
              "div",
              "row-actions",
              button("编辑", "quiet", () => openEndpointModal(idx, ep, (i, nextEp) => saveConfig(upsertEndpointInConfig(cfg, i, nextEp)))),
              button("删除", "danger", () => saveConfig(removeEndpointFromConfig(cfg, idx))),
            ),
          ),
        );

  const editorCard = sectionCard(
    "connect.json 端点配置",
    "保存前通过 reach-connect check 严格校验（fail-closed）并自动备份 connect.json.bak。",
    [
      button("＋ 添加端点", "primary", () => openEndpointModal(-1, null, (i, nextEp) => saveConfig(upsertEndpointInConfig(cfg, i, nextEp))), {
        id: "add-endpoint-btn",
        disabled: !binAvail,
      }),
    ],
    [
      el("div", "stack", ...epRows),
      el("details", "accordion", el("summary", {}, "查看当前 connect.json 原始预览"), el("pre", { id: "connect-raw-preview", class: "code-block" }, JSON.stringify(cfg, null, 2))),
    ],
  );

  root.replaceChildren(statusCard, editorCard, buildKeygenSection(actions, binAvail));
}
