// Tab 3: Connect — Live endpoint status, lifecycle controls, visual connect.json cards, and Keygen studio.
import {
  defaultEndpointTemplate,
  openEndpointModal,
  removeEndpointFromConfig,
  upsertEndpointInConfig,
} from "./connect_editor.js";
import { $, button, confirmAction, copyText, dataTable, el, emptyBox, pill, pillDot, sectionCard, segBar, showToast } from "./dom.js";
import { t } from "./i18n.js";
import { store } from "./state.js";

export { defaultEndpointTemplate, removeEndpointFromConfig, upsertEndpointInConfig };

function stateTone(state) {
  if (state === "connected" || state === "listening") return "ok";
  if (state === "connecting" || state === "reconnecting") return "warn";
  if (state === "error" || state === "failed") return "err";
  return "";
}

function kindTone(kind) {
  if (kind === "ssh") return "ok";
  if (kind === "tls" || kind === "gateway") return "cyan";
  if (kind === "proxy") return "warn";
  return "accent";
}

function summarizeEndpoint(ep) {
  const parts = [];
  if (ep.kind === "ssh") {
    if (ep.host) parts.push(["alias", ep.host]);
    if (ep.hostname) parts.push(["host", ep.hostname]);
    if (ep.remote_port != null) parts.push(["remote", `:${ep.remote_port}`]);
  } else if (ep.kind === "tls") {
    if (ep.listen) parts.push(["listen", ep.listen]);
    if (ep.mtls) parts.push(["mTLS", ep.mtls]);
  } else if (ep.kind === "relay") {
    if (ep.relay_host) parts.push(["relay", `${ep.relay_host}:${ep.relay_port ?? 443}`]);
    if (ep.sni_label) parts.push(["sni", ep.sni_label]);
    if (ep.transport) parts.push(["proto", ep.transport]);
  } else if (ep.kind === "proxy") {
    if (ep.listen) parts.push(["listen", ep.listen]);
    if (ep.relay_host) parts.push(["relay", `${ep.relay_host}:${ep.relay_port ?? 443}`]);
    if (ep.sni) parts.push(["sni", ep.sni]);
  } else if (ep.kind === "gateway") {
    if (ep.listen) parts.push(["listen", ep.listen]);
    parts.push(["peers", String(Array.isArray(ep.peers) ? ep.peers.length : 0)]);
    if (ep.default_peer) parts.push(["default", ep.default_peer]);
    if (ep.auth_token_file) parts.push(["auth", ep.auth_token_file]);
  }
  if (ep.proxy) parts.push(["proxy", ep.proxy]);
  if (ep.target) parts.push(["target", ep.target]);
  return parts;
}

function renderStatusTable(snap) {
  if (!snap || !Array.isArray(snap.endpoints) || snap.endpoints.length === 0) {
    return emptyBox(t("当前没有活跃的连接器端点快照。"));
  }
  const rows = snap.endpoints.map((ep) => {
    const tone = stateTone(ep.state);
    return el(
      "tr",
      {},
      el("td", {}, el("strong", {}, ep.name || "--")),
      el("td", {}, pill((ep.kind || "--").toUpperCase(), kindTone(ep.kind))),
      el("td", {}, pillDot(ep.state || "--", tone, tone === "ok")),
      el("td", {}, el("code", "small", ep.detail || snap.target || "--")),
      el("td", "num", String(ep.reconnects ?? 0)),
      el("td", {}, snap.stale ? pill(t("过期 {n}s", { n: snap.age_secs }), "warn") : pillDot(t("实时"), "ok", false)),
    );
  });
  return dataTable([t("名称"), t("协议"), t("状态"), t("地址 / 详情"), t("重连次数"), t("新鲜度")], rows);
}

function buildKeygenSection(actions, binAvail) {
  const kg = store.keygen;
  let kind = kg.kind === "self_signed" ? "self_signed" : "ed25519";
  const resultBox = el("div", { id: "keygen-result", class: "keygen-result", hidden: true });
  const nameInput = el("input", {
    id: "keygen-name",
    placeholder: "node-1",
    maxlength: "48",
    value: kg.name || "",
    onInput: (e) => { kg.name = e.target.value; },
  });
  const sanInput = el("input", {
    id: "keygen-san",
    placeholder: "node-1.reach.internal",
    value: kg.san || "",
    onInput: (e) => { kg.san = e.target.value; },
  });
  const daysInput = el("input", {
    id: "keygen-days",
    type: "number",
    value: kg.days || "3650",
    min: "1",
    max: "36500",
    onInput: (e) => { kg.days = e.target.value; },
  });
  const forceInput = el("input", {
    id: "keygen-force",
    type: "checkbox",
    checked: Boolean(kg.force),
    onChange: (e) => { kg.force = Boolean(e.target.checked); },
  });
  const sanWrap = el("div", { class: "field", hidden: kind !== "self_signed" }, el("label", { for: "keygen-san" }, t("SAN 域名")), sanInput);
  const daysWrap = el("div", { class: "field", hidden: kind !== "self_signed" }, el("label", { for: "keygen-days" }, t("有效天数")), daysInput);

  const renderKeygenResult = (res) => {
    if (!res) {
      resultBox.hidden = true;
      resultBox.replaceChildren();
      return;
    }
    const copyVal = res.tenants_snippet || res.spki_sha256 || "";
    resultBox.replaceChildren(
      el(
        "div",
        "code-frame",
        el(
          "div",
          "code-frame-head",
          el("strong", {}, t("已生成 {kind} ({name})", { kind: res.kind, name: res.name })),
          copyVal ? button(t("一键复制摘要"), "term-btn", () => copyText(copyVal), { iconName: "copy" }) : null,
        ),
        el("pre", "code-block", JSON.stringify(res, null, 2)),
      ),
    );
    resultBox.hidden = false;
  };
  renderKeygenResult(kg.lastResult);

  const kindBar = segBar(
    [
      { id: "ed25519", label: t("Ed25519 密钥对") },
      { id: "self_signed", label: t("Self-Signed X.509 证书") },
    ],
    kind,
    (next) => {
      kind = next;
      kg.kind = next;
      sanWrap.hidden = kind !== "self_signed";
      daysWrap.hidden = kind !== "self_signed";
    },
  );

  const runBtn = button(
    t("生成密钥 / 证书"),
    "primary",
    async () => {
      if (runBtn.disabled) return;
      const epoch = store.authEpoch;
      runBtn.dataset.busy = "1";
      runBtn.disabled = true;
      try {
        const body = { kind, name: nameInput.value.trim(), force: forceInput.checked };
        if (kind === "self_signed") {
          body.san = sanInput.value.trim();
          body.days = Number(daysInput.value || 3650);
        }
        const res = await actions.onKeygen?.(body);
        if (!res || epoch !== store.authEpoch) return;
        kg.lastResult = res;
        renderKeygenResult(res);
      } catch (err) {
        if (epoch === store.authEpoch) showToast(err.message || t("生成失败"), "err");
      } finally {
        delete runBtn.dataset.busy;
        const liveAvail = runBtn.dataset.binAvail !== undefined ? runBtn.dataset.binAvail === "1" : Boolean(binAvail);
        runBtn.disabled = !liveAvail;
      }
    },
    { id: "keygen-submit-btn", disabled: !binAvail, iconName: "shield" },
  );

  return sectionCard(
    t("密钥与自签名证书生成 (Keygen)"),
    t("密钥仅写入 <REACH_HOME>/keys/，HTTP 响应绝不回显私钥内容。"),
    [kindBar],
    [
      el(
        "div",
        "form-grid",
        el("div", "field", el("label", { for: "keygen-name" }, t("名称标识 ([a-zA-Z0-9][a-zA-Z0-9_-]{0,47})")), nameInput),
        sanWrap,
        daysWrap,
        el("div", "field", el("label", "checkbox-row", forceInput, el("span", {}, t("允许覆盖已有同名文件 (force)")))),
      ),
      el("div", "dialog-foot", runBtn),
      resultBox,
    ],
  );
}

export function renderConnectTab(actions = {}, { fromPoll = false, force = false } = {}) {
  const root = $("panel-connect");
  if (!root) return;
  const cd = store.connectData || null;
  const loaded = Boolean(cd);
  const configBroken = loaded && cd.config == null && cd.config_exists === true;
  const editable = loaded && !configBroken;
  const binAvail = Boolean(cd?.binary_available ?? store.state?.connect_binary_available);
  const snap = store.state?.connect || cd?.status || null;

  if (fromPoll && $("connect-status-table-wrap")) {
    $("connect-status-table-wrap").replaceChildren(renderStatusTable(snap));
    return;
  }

  const cfg = cd?.config || { target: store.state?.listen || "127.0.0.1:42373", endpoints: [] };
  const endpoints = Array.isArray(cfg.endpoints) ? cfg.endpoints : [];

  const statusCard = sectionCard(
    t("连接器隧道状态"),
    binAvail ? t("管理 reach-connect 守护进程并实时监控各隧道端点状态。") : t("未检测到 reach-connect 可执行文件（已禁用写入与启停）。"),
    [
      button(t("启动"), "primary btn-sm", () => actions.onConnectAction?.("start"), { disabled: !binAvail, iconName: "play" }),
      button(t("重启"), "quiet btn-sm", () => actions.onConnectAction?.("restart"), { disabled: !binAvail, iconName: "rotate" }),
      button(t("停止"), "danger btn-sm", async () => {
        const ok = await confirmAction({
          title: t("停止 reach-connect"),
          message: t("确定停止连接器进程？正在使用的远端隧道连接将被中断。"),
          confirmLabel: t("确认停止"),
          danger: true,
        });
        if (ok) actions.onConnectAction?.("stop");
      }, { disabled: !binAvail, iconName: "stop" }),
    ],
    [el("div", { id: "connect-status-table-wrap" }, renderStatusTable(snap))],
  );

  const saveConfig = async (nextCfg) => {
    if (!editable) {
      showToast(t("connect.json 尚未加载完成，请稍后重试"), "err");
      return false;
    }
    try {
      await actions.onSaveConnectConfig?.(nextCfg);
      showToast(t("connect.json 已校验并保存"), "ok");
      return true;
    } catch (err) {
      showToast(err.message || t("保存 connect.json 失败"), "err");
      return false;
    }
  };

  let epRows;
  if (!loaded) {
    epRows = [emptyBox(t("正在读取 connect.json 配置…"))];
  } else if (configBroken) {
    epRows = [emptyBox(t("connect.json 解析失败，无法安全编辑；请先在终端运行 reach-connect check 排查。"))];
  } else if (endpoints.length === 0) {
    epRows = [emptyBox(t("connect.json 中暂无端点。点击右上角“添加端点”创建 ssh / tls / relay / proxy / gateway 隧道。"))];
  } else {
    epRows = endpoints.map((ep, idx) => {
      const tone = kindTone(ep.kind);
      const kvPairs = summarizeEndpoint(ep);
      return el(
        "div",
        tone === "accent" ? "row-card" : `row-card tone-${tone}`,
        el(
          "div",
          "row-main",
          el("div", "row-title", el("span", {}, ep.name || `endpoint-${idx}`), pill((ep.kind || "unknown").toUpperCase(), tone)),
          el(
            "div",
            "row-meta",
            ...(kvPairs.length > 0
              ? kvPairs.map(([k, v]) => el("span", "meta-tag", `${k}: `, el("code", {}, v)))
              : [el("code", "small", JSON.stringify(ep))]),
          ),
        ),
        el(
          "div",
          "row-actions",
          button(t("编辑"), "quiet btn-sm", () => openEndpointModal(idx, ep, (i, nextEp) => saveConfig(upsertEndpointInConfig(cfg, i, nextEp))), { disabled: !binAvail || !editable, iconName: "edit" }),
          button(t("删除"), "danger btn-sm", async () => {
            const ok = await confirmAction({
              title: t("删除端点：{name}", { name: ep.name || `endpoint-${idx}` }),
              message: t("删除后将通过 reach-connect check 重新校验并写回 connect.json，确定删除？"),
              confirmLabel: t("删除端点"),
              danger: true,
            });
            if (ok) saveConfig(removeEndpointFromConfig(cfg, idx));
          }, { disabled: !binAvail || !editable, iconName: "trash" }),
        ),
      );
    });
  }

  const rawJsonText = JSON.stringify(cfg, null, 2);
  const editorCard = sectionCard(
    t("connect.json 端点配置"),
    t("保存前通过 reach-connect check 严格校验（fail-closed）并自动备份 connect.json.bak。"),
    [
      button(t("添加端点"), "primary btn-sm", () => openEndpointModal(-1, null, (i, nextEp) => saveConfig(upsertEndpointInConfig(cfg, i, nextEp))), {
        id: "add-endpoint-btn",
        disabled: !binAvail || !editable,
        iconName: "plus",
      }),
    ],
    [
      el("div", "stack", ...epRows),
      el(
        "details",
        { id: "connect-raw-details", class: "accordion" },
        el("summary", {}, t("查看当前 connect.json 原始预览")),
        el(
          "div",
          "code-frame",
          el("div", "code-frame-head", el("span", "mono", "connect.json"), button(t("复制 JSON"), "term-btn", () => copyText(rawJsonText, t("已复制 connect.json")), { iconName: "copy" })),
          el("pre", { id: "connect-raw-preview", class: "code-block" }, rawJsonText),
        ),
      ),
    ],
  );

  if (!force && $("connect-status-wrap") && $("connect-editor-wrap") && $("connect-keygen-wrap")) {
    const prevOpen = Boolean($("connect-raw-details")?.open);
    $("connect-status-wrap").replaceChildren(statusCard);
    $("connect-editor-wrap").replaceChildren(editorCard);
    if (prevOpen && $("connect-raw-details")) $("connect-raw-details").open = true;
    const keygenBtn = $("keygen-submit-btn");
    if (keygenBtn) {
      keygenBtn.dataset.binAvail = binAvail ? "1" : "0";
      if (keygenBtn.dataset.busy !== "1") keygenBtn.disabled = !binAvail;
    }
    return;
  }
  root.replaceChildren(
    el("div", { id: "connect-status-wrap" }, statusCard),
    el("div", { id: "connect-editor-wrap" }, editorCard),
    el("div", { id: "connect-keygen-wrap" }, buildKeygenSection(actions, binAvail)),
  );
}
