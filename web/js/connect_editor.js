// Connect endpoint templates, CRUD helpers, and visual endpoint editor dialog.
import { $, button, closeDialog, el, openDialog } from "./dom.js";
import { t } from "./i18n.js";
import { store } from "./state.js";

export function defaultEndpointTemplate(kind) {
  switch (kind) {
    case "tls":
      return { name: "direct-tls", kind: "tls", listen: "[::]:8443", cert: "certs/fullchain.pem", key: "certs/privkey.pem", mtls: "off" };
    case "relay":
      return {
        name: "relay-host", kind: "relay", relay_host: "relay.example.com", relay_port: 443,
        control_sni: "ctrl.relay.example.com", node_id: "node-1", sni_label: "node-1.reach.internal",
        auth: "ed25519", key_file: "keys/node.key", tls_cert: "certs/fullchain.pem", tls_key: "certs/privkey.pem",
        transport: "wss", relay_spki_sha256: "",
      };
    case "proxy":
      return {
        name: "mode-b-proxy", kind: "proxy", listen: "127.0.0.1:42375", relay_host: "relay.example.com",
        relay_port: 443, sni: "node-1.reach.internal", pinned_spki_sha256: "",
      };
    case "gateway":
      return {
        name: "gateway", kind: "gateway", listen: "127.0.0.1:42400", peers: [],
      };
    default:
      return { name: "primary-ssh", kind: "ssh", host: "alias", hostname: "1.2.3.4", host_key_alias: "reach-host", remote_port: 18080 };
  }
}

export function upsertEndpointInConfig(cfg, index, ep) {
  const next = { target: cfg?.target || store.state?.listen || "127.0.0.1:42373", endpoints: [...(cfg?.endpoints || [])] };
  if (index >= 0 && index < next.endpoints.length) next.endpoints[index] = ep;
  else next.endpoints.push(ep);
  return next;
}

export function removeEndpointFromConfig(cfg, index) {
  const next = { target: cfg?.target || store.state?.listen || "127.0.0.1:42373", endpoints: [...(cfg?.endpoints || [])] };
  if (index >= 0 && index < next.endpoints.length) next.endpoints.splice(index, 1);
  return next;
}

function cloneConfigForGatewayMutation(cfg, gwIndex) {
  const cloned = cloneEndpointDraft({
    target: cfg?.target || store.state?.listen || "127.0.0.1:42373",
    endpoints: Array.isArray(cfg?.endpoints) ? cfg.endpoints : [],
  });
  const gw = cloned.endpoints[gwIndex];
  if (!gw || gw.kind !== "gateway") return null;
  if (!Array.isArray(gw.peers)) gw.peers = [];
  return { next: cloned, gw };
}

export function setGatewayDefaultPeer(cfg, gwIndex, peerName) {
  const ctx = cloneConfigForGatewayMutation(cfg, gwIndex);
  if (!ctx) return cfg;
  const target = String(peerName || "").trim();
  ctx.gw.default_peer = target || undefined;
  return ctx.next;
}

export function setGatewayPeerPolicy(cfg, gwIndex, peerName, policy) {
  const ctx = cloneConfigForGatewayMutation(cfg, gwIndex);
  if (!ctx) return cfg;
  const peer = ctx.gw.peers.find((p) => String(p?.name || "").toLowerCase() === String(peerName || "").toLowerCase());
  if (!peer) return cfg;
  peer.policy = policy;
  return ctx.next;
}

export function bumpGatewayPeerLeaseEpoch(cfg, gwIndex, peerName) {
  const ctx = cloneConfigForGatewayMutation(cfg, gwIndex);
  if (!ctx) return cfg;
  const peer = ctx.gw.peers.find((p) => String(p?.name || "").toLowerCase() === String(peerName || "").toLowerCase());
  if (!peer) return cfg;
  const cur = Number.isFinite(Number(peer.lease_epoch)) && Number(peer.lease_epoch) >= 0 ? Math.floor(Number(peer.lease_epoch)) : 0;
  peer.lease_epoch = cur + 1;
  return ctx.next;
}

const SPKI_PIN_KEYS = new Set(["relay_spki_sha256", "pinned_spki_sha256"]);

export function formatSpkiPins(val) {
  if (Array.isArray(val)) return val.map((s) => String(s).trim()).filter(Boolean).join(", ");
  return val == null ? "" : String(val).trim();
}

export function parseSpkiPins(val) {
  const parts = (Array.isArray(val) ? val : String(val ?? "").split(","))
    .map((s) => String(s).trim())
    .filter(Boolean);
  if (parts.length === 0) return undefined;
  return parts.length === 1 ? parts[0] : parts;
}

function cloneEndpointDraft(obj) {
  if (typeof globalThis.structuredClone === "function") {
    return globalThis.structuredClone(obj);
  }
  return JSON.parse(JSON.stringify(obj));
}

let activeEndpointRerender = null;

export function rerenderOpenEndpointModal() {
  if ($("endpoint-dialog")?.open && typeof activeEndpointRerender === "function") {
    activeEndpointRerender();
  }
}

export function openEndpointModal(index, existing, onSaveEndpoint) {
  const form = $("endpoint-form");
  if (!form) return;
  let draft = existing ? cloneEndpointDraft(existing) : defaultEndpointTemplate("ssh");
  const draftsByKind = new Map([[draft.kind, cloneEndpointDraft(draft)]]);

  function fieldInput(label, key, type = "text", placeholder = "") {
    const isPin = SPKI_PIN_KEYS.has(key);
    const inputId = `endpoint-field-${key}`;
    const inputAttrs = {
      id: inputId,
      name: key,
      type,
      value: isPin ? formatSpkiPins(draft[key]) : draft[key] ?? "",
      placeholder,
      onInput: (e) => {
        const val = e.target.value;
        draft[key] = type === "number" ? (val === "" ? undefined : Number(val)) : val;
        draftsByKind.set(draft.kind, cloneEndpointDraft(draft));
      },
    };
    if (type === "number") {
      inputAttrs.min = "1";
      inputAttrs.max = "65535";
    }
    return el(
      "div",
      "field",
      el("label", { for: inputId }, label),
      el("input", inputAttrs),
    );
  }

  function renderFields() {
    const kindSelect = el(
      "select",
      {
        id: "endpoint-field-kind",
        name: "kind",
        onChange: (e) => {
          const nextKind = e.target.value;
          draftsByKind.set(draft.kind, cloneEndpointDraft(draft));
          const base = draftsByKind.has(nextKind)
            ? cloneEndpointDraft(draftsByKind.get(nextKind))
            : defaultEndpointTemplate(nextKind);
          const carried = {};
          for (const [k, v] of Object.entries(draft)) {
            if (k === "kind" || k === "transport" || k === "peers" || k === "default_peer" || k === "auth_token_file" || k === "fleet") continue;
            if (k in base && v !== undefined && v !== null && v !== "") carried[k] = v;
          }
          draft = { ...base, ...carried, kind: nextKind };
          if (draft.kind === "relay" && draft.transport === "alpn") draft.transport = "tls-alpn";
          draftsByKind.set(nextKind, cloneEndpointDraft(draft));
          renderFields();
        },
      },
      ...["ssh", "tls", "relay", "proxy", "gateway"].map((k) => el("option", { value: k, selected: draft.kind === k }, k)),
    );

    const coreFields = [
      el("div", "field", el("label", { for: "endpoint-field-kind" }, t("端点类型 (kind)")), kindSelect),
      fieldInput(t("名称 (name)"), "name", "text", "primary-ssh"),
    ];
    // ProxyEndpointConfig & GatewayEndpointConfig reject `target` under #[serde(deny_unknown_fields)].
    const omitsTarget = draft.kind === "proxy" || draft.kind === "gateway";
    const advFields = omitsTarget ? [] : [fieldInput(t("覆盖目标地址 (target，可选)"), "target", "text", "127.0.0.1:42373")];

    if (draft.kind === "ssh") {
      coreFields.push(
        fieldInput(t("SSH Config Alias (host)"), "host"),
        fieldInput(t("服务器地址 (hostname)"), "hostname"),
        fieldInput(t("Known Host 别名 (host_key_alias)"), "host_key_alias"),
        fieldInput(t("远端端口 (remote_port)"), "remote_port", "number"),
      );
      advFields.push(fieldInput(t("出站代理 (proxy，可选)"), "proxy", "text", "socks5://127.0.0.1:7890"));
    } else if (draft.kind === "tls") {
      coreFields.push(
        fieldInput(t("监听地址 (listen)"), "listen"),
        fieldInput(t("证书路径 (cert)"), "cert"),
        fieldInput(t("私钥路径 (key)"), "key"),
        fieldInput(t("mTLS 模式 (off / optional / required)"), "mtls"),
      );
      advFields.push(
        fieldInput(t("客户端 CA (client_ca，可选)"), "client_ca"),
        fieldInput(t("客户端 SPKI Pin (pinned_spki_sha256，可选)"), "pinned_spki_sha256"),
      );
    } else if (draft.kind === "relay") {
      draft.transport = draft.transport === "alpn" ? "tls-alpn" : (draft.transport || "wss");
      const transportSelect = el(
        "select",
        {
          id: "endpoint-field-transport",
          name: "transport",
          value: draft.transport,
          onChange: (e) => {
            draft.transport = e.target.value;
            draftsByKind.set(draft.kind, cloneEndpointDraft(draft));
          },
        },
        ...["wss", "tls-alpn"].map((tr) => el("option", { value: tr, selected: draft.transport === tr }, tr)),
      );
      coreFields.push(
        fieldInput(t("中继主机 (relay_host)"), "relay_host"),
        fieldInput(t("中继端口 (relay_port)"), "relay_port", "number"),
        fieldInput(t("控制面 SNI (control_sni)"), "control_sni"),
        fieldInput(t("节点 ID (node_id)"), "node_id"),
        fieldInput(t("SNI 标签 (sni_label)"), "sni_label"),
        fieldInput(t("认证方式 (ed25519 / hmac-sha256)"), "auth"),
        fieldInput(t("密钥路径 (key_file)"), "key_file"),
        fieldInput(t("TLS 证书 (tls_cert)"), "tls_cert"),
        fieldInput(t("TLS 私钥 (tls_key)"), "tls_key"),
      );
      advFields.push(
        el("div", "field", el("label", { for: "endpoint-field-transport" }, t("传输协议 (wss / tls-alpn)")), transportSelect),
        fieldInput(t("中继 SPKI Pin (relay_spki_sha256)"), "relay_spki_sha256"),
        fieldInput(t("中继 CA (relay_ca，可选)"), "relay_ca"),
        fieldInput(t("mTLS 模式 (off / optional / required)"), "mtls"),
        fieldInput(t("客户端 CA (client_ca，可选)"), "client_ca"),
        fieldInput(t("客户端 SPKI Pin (pinned_spki_sha256，可选)"), "pinned_spki_sha256"),
        fieldInput(t("出站代理 (proxy，可选)"), "proxy"),
      );
    } else if (draft.kind === "proxy") {
      coreFields.push(
        fieldInput(t("本机监听 (listen)"), "listen"),
        fieldInput(t("中继主机 (relay_host)"), "relay_host"),
        fieldInput(t("中继端口 (relay_port)"), "relay_port", "number"),
        fieldInput(t("目标 SNI (sni)"), "sni"),
        fieldInput(t("主机 SPKI Pin (pinned_spki_sha256)"), "pinned_spki_sha256"),
      );
      advFields.push(
        fieldInput(t("客户端证书 (client_cert，可选)"), "client_cert"),
        fieldInput(t("客户端私钥 (client_key，可选)"), "client_key"),
        fieldInput(t("出站代理 (proxy，可选)"), "proxy"),
      );
    } else if (draft.kind === "gateway") {
      const peerCount = Array.isArray(draft.peers) ? draft.peers.length : 0;
      const fleet = draft.fleet && typeof draft.fleet === "object" ? draft.fleet : {};
      const ensureFleet = () => {
        if (!draft.fleet || typeof draft.fleet !== "object") {
          draft.fleet = { enabled: false, mode: "auto_default", surface: "split", lease_ttl_secs: 3600 };
        }
        return draft.fleet;
      };
      const fleetEnabledEl = el("input", {
        id: "endpoint-field-fleet-enabled",
        type: "checkbox",
        checked: Boolean(fleet.enabled),
        onChange: (e) => {
          const f = ensureFleet();
          f.enabled = Boolean(e.target.checked);
          draftsByKind.set(draft.kind, cloneEndpointDraft(draft));
        },
      });
      const fleetMode = fleet.mode || "auto_default";
      const fleetModeSelect = el(
        "select",
        {
          id: "endpoint-field-fleet-mode",
          value: fleetMode,
          onChange: (e) => {
            const f = ensureFleet();
            f.mode = e.target.value;
            draftsByKind.set(draft.kind, cloneEndpointDraft(draft));
          },
        },
        ...["auto_default", "strict"].map((m) => el("option", { value: m, selected: fleetMode === m }, m)),
      );
      const fleetSurface = fleet.surface || "split";
      const fleetSurfaceSelect = el(
        "select",
        {
          id: "endpoint-field-fleet-surface",
          value: fleetSurface,
          onChange: (e) => {
            const f = ensureFleet();
            f.surface = e.target.value;
            draftsByKind.set(draft.kind, cloneEndpointDraft(draft));
          },
        },
        ...["split", "unified"].map((s) => el("option", { value: s, selected: fleetSurface === s }, s)),
      );
      const fleetTtlEl = el("input", {
        id: "endpoint-field-fleet-ttl",
        type: "number",
        min: "60",
        max: "86400",
        value: fleet.lease_ttl_secs != null ? String(fleet.lease_ttl_secs) : "3600",
        onInput: (e) => {
          const f = ensureFleet();
          f.lease_ttl_secs = e.target.value === "" ? undefined : Number(e.target.value);
          draftsByKind.set(draft.kind, cloneEndpointDraft(draft));
        },
      });
      const fleetKeyFileEl = el("input", {
        id: "endpoint-field-fleet-key-file",
        type: "text",
        placeholder: "state/fleet-lease.key",
        value: fleet.lease_key_file ?? "",
        onInput: (e) => {
          const f = ensureFleet();
          f.lease_key_file = e.target.value;
          draftsByKind.set(draft.kind, cloneEndpointDraft(draft));
        },
      });
      coreFields.push(
        fieldInput(t("本机监听 (listen)"), "listen", "text", "127.0.0.1:42400"),
        fieldInput(t("默认节点 (default_peer，可选)"), "default_peer"),
        el(
          "div",
          "field",
          el("label", {}, t("已配置节点 (peers)")),
          el("code", "small", t("已保留 {n} 个 peer 路由（通过 reach-connect peer add/remove 管理）", { n: peerCount })),
        ),
      );
      advFields.push(
        fieldInput(t("网关鉴权令牌文件 (auth_token_file，可选)"), "auth_token_file", "text", "keys/gateway.token"),
        el(
          "div",
          "field full",
          el("label", "checkbox-row", fleetEnabledEl, el("span", {}, t("启用 Fleet 单 MCP 路由 (/fleet/mcp，需配置 auth_token_file)"))),
        ),
        el("div", "field", el("label", { for: "endpoint-field-fleet-mode" }, t("Fleet 路由模式 (fleet.mode)")), fleetModeSelect),
        el("div", "field", el("label", { for: "endpoint-field-fleet-surface" }, t("Fleet 工具面 (fleet.surface)")), fleetSurfaceSelect),
        el("div", "field", el("label", { for: "endpoint-field-fleet-ttl" }, t("租约有效期秒数 (fleet.lease_ttl_secs)")), fleetTtlEl),
        el("div", "field", el("label", { for: "endpoint-field-fleet-key-file" }, t("Fleet 签名密钥路径 (fleet.lease_key_file，可选)")), fleetKeyFileEl),
      );
    }

    const prevAdvOpen = Boolean(
      (form.children || []).find((c) => c?.tagName === "DETAILS")?.open,
    );
    const advAccordion = el(
      "details",
      "accordion",
      el("summary", {}, t("高级字段 (advanced / optional)")),
      el("div", "form-grid", ...advFields),
    );
    if (prevAdvOpen) advAccordion.open = true;
    submitBtn = el("button", { type: "submit", class: "primary" }, t("应用端点"));

    form.replaceChildren(
      el("div", "form-grid", ...coreFields),
      advAccordion,
      el(
        "div",
        "dialog-foot",
        button(t("取消"), "quiet", () => closeDialog("endpoint-dialog")),
        submitBtn,
      ),
    );
  }
  activeEndpointRerender = renderFields;

  let submitBtn = null;
  form.onsubmit = async (e) => {
    e.preventDefault();
    if (submitBtn?.disabled) return;
    const cleaned = {};
    for (const [k, v] of Object.entries(draft)) {
      if ((draft.kind === "proxy" || draft.kind === "gateway") && k === "target") continue;
      if (draft.kind !== "gateway" && (k === "peers" || k === "default_peer" || k === "auth_token_file" || k === "fleet")) continue;
      if (k === "fleet" && v && typeof v === "object") {
        if (v.enabled || existing?.fleet) {
          const cleanedFleet = {
            enabled: Boolean(v.enabled),
            mode: v.mode || "auto_default",
            surface: v.surface || "split",
          };
          if (Number.isFinite(Number(v.lease_ttl_secs)) && Number(v.lease_ttl_secs) > 0) {
            cleanedFleet.lease_ttl_secs = Number(v.lease_ttl_secs);
          }
          const keyFile = String(v.lease_key_file ?? "").trim();
          if (keyFile) {
            cleanedFleet.lease_key_file = keyFile;
          }
          cleaned.fleet = cleanedFleet;
        }
        continue;
      }
      if (SPKI_PIN_KEYS.has(k)) {
        const parsed = parseSpkiPins(v);
        if (parsed !== undefined) cleaned[k] = parsed;
        continue;
      }
      if (v !== "" && v !== undefined && v !== null) cleaned[k] = v;
    }
    if (draft.kind === "gateway") {
      cleaned.peers = Array.isArray(draft.peers) ? draft.peers : [];
    }
    if (submitBtn) submitBtn.disabled = true;
    try {
      if ((await onSaveEndpoint(index, cleaned)) !== false) closeDialog("endpoint-dialog");
    } finally {
      if (submitBtn) submitBtn.disabled = false;
    }
  };

  renderFields();
  openDialog("endpoint-dialog");
}
