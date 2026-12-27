// Connect endpoint templates, CRUD helpers, and visual endpoint editor dialog.
import { $, button, closeDialog, el, openDialog } from "./dom.js";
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

export function openEndpointModal(index, existing, onSaveEndpoint) {
  const form = $("endpoint-form");
  if (!form) return;
  let draft = existing ? { ...existing } : defaultEndpointTemplate("ssh");

  function fieldInput(label, key, type = "text", placeholder = "") {
    const isPin = SPKI_PIN_KEYS.has(key);
    return el(
      "div",
      "field",
      el("label", {}, label),
      el("input", {
        name: key,
        type,
        value: isPin ? formatSpkiPins(draft[key]) : draft[key] ?? "",
        placeholder,
        onInput: (e) => {
          const val = e.target.value;
          draft[key] = type === "number" ? (val === "" ? undefined : Number(val)) : val;
        },
      }),
    );
  }

  function renderFields() {
    const kindSelect = el(
      "select",
      {
        name: "kind",
        onChange: (e) => {
          draft = defaultEndpointTemplate(e.target.value);
          renderFields();
        },
      },
      ...["ssh", "tls", "relay", "proxy"].map((k) => el("option", { value: k, selected: draft.kind === k }, k)),
    );

    const coreFields = [
      el("div", "field", el("label", {}, "端点类型 (kind)"), kindSelect),
      fieldInput("名称 (name)", "name", "text", "primary-ssh"),
    ];
    // ProxyEndpointConfig rejects `target` under #[serde(deny_unknown_fields)].
    const advFields = draft.kind === "proxy" ? [] : [fieldInput("覆盖目标地址 (target，可选)", "target", "text", "127.0.0.1:42373")];

    if (draft.kind === "ssh") {
      coreFields.push(
        fieldInput("SSH Config Alias (host)", "host"),
        fieldInput("服务器地址 (hostname)", "hostname"),
        fieldInput("Known Host 别名 (host_key_alias)", "host_key_alias"),
        fieldInput("远端端口 (remote_port)", "remote_port", "number"),
      );
      advFields.push(fieldInput("出站代理 (proxy，可选)", "proxy", "text", "socks5://127.0.0.1:7890"));
    } else if (draft.kind === "tls") {
      coreFields.push(
        fieldInput("监听地址 (listen)", "listen"),
        fieldInput("证书路径 (cert)", "cert"),
        fieldInput("私钥路径 (key)", "key"),
        fieldInput("mTLS 模式 (off / optional / required)", "mtls"),
      );
      advFields.push(
        fieldInput("客户端 CA (client_ca，可选)", "client_ca"),
        fieldInput("客户端 SPKI Pin (pinned_spki_sha256，可选)", "pinned_spki_sha256"),
      );
    } else if (draft.kind === "relay") {
      draft.transport = draft.transport === "alpn" ? "tls-alpn" : (draft.transport || "wss");
      const transportSelect = el(
        "select",
        { name: "transport", value: draft.transport, onChange: (e) => { draft.transport = e.target.value; } },
        ...["wss", "tls-alpn"].map((t) => el("option", { value: t, selected: draft.transport === t }, t)),
      );
      coreFields.push(
        fieldInput("中继主机 (relay_host)", "relay_host"),
        fieldInput("中继端口 (relay_port)", "relay_port", "number"),
        fieldInput("控制面 SNI (control_sni)", "control_sni"),
        fieldInput("节点 ID (node_id)", "node_id"),
        fieldInput("SNI 标签 (sni_label)", "sni_label"),
        fieldInput("认证方式 (ed25519 / hmac-sha256)", "auth"),
        fieldInput("密钥路径 (key_file)", "key_file"),
        fieldInput("TLS 证书 (tls_cert)", "tls_cert"),
        fieldInput("TLS 私钥 (tls_key)", "tls_key"),
      );
      advFields.push(
        el("div", "field", el("label", {}, "传输协议 (wss / tls-alpn)"), transportSelect),
        fieldInput("中继 SPKI Pin (relay_spki_sha256)", "relay_spki_sha256"),
        fieldInput("中继 CA (relay_ca，可选)", "relay_ca"),
        fieldInput("mTLS 模式 (off / optional / required)", "mtls"),
        fieldInput("客户端 CA (client_ca，可选)", "client_ca"),
        fieldInput("客户端 SPKI Pin (pinned_spki_sha256，可选)", "pinned_spki_sha256"),
        fieldInput("出站代理 (proxy，可选)", "proxy"),
      );
    } else if (draft.kind === "proxy") {
      coreFields.push(
        fieldInput("本机监听 (listen)", "listen"),
        fieldInput("中继主机 (relay_host)", "relay_host"),
        fieldInput("中继端口 (relay_port)", "relay_port", "number"),
        fieldInput("目标 SNI (sni)", "sni"),
        fieldInput("主机 SPKI Pin (pinned_spki_sha256)", "pinned_spki_sha256"),
      );
      advFields.push(
        fieldInput("客户端证书 (client_cert，可选)", "client_cert"),
        fieldInput("客户端私钥 (client_key，可选)", "client_key"),
        fieldInput("出站代理 (proxy，可选)", "proxy"),
      );
    }

    const advAccordion = el(
      "details",
      "accordion",
      el("summary", {}, "高级字段 (advanced / optional)"),
      el("div", "form-grid", ...advFields),
    );
    submitBtn = el("button", { type: "submit", class: "primary" }, "应用端点");

    form.replaceChildren(
      el("div", "form-grid", ...coreFields),
      advAccordion,
      el(
        "div",
        "dialog-foot",
        button("取消", "quiet", () => closeDialog("endpoint-dialog")),
        submitBtn,
      ),
    );
  }

  let submitBtn = null;
  form.onsubmit = async (e) => {
    e.preventDefault();
    if (submitBtn?.disabled) return;
    const cleaned = {};
    for (const [k, v] of Object.entries(draft)) {
      if (draft.kind === "proxy" && k === "target") continue;
      if (SPKI_PIN_KEYS.has(k)) {
        const parsed = parseSpkiPins(v);
        if (parsed !== undefined) cleaned[k] = parsed;
        continue;
      }
      if (v !== "" && v !== undefined && v !== null) cleaned[k] = v;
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
