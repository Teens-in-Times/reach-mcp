// Tab 5: System Settings — 2-column Reach Core config.json editor + smart on-demand Self-Upgrade aside.
import { $, button, confirmAction, el, pill, sectionCard, showToast } from "./dom.js";
import { icon } from "./icons.js";
import { t } from "./i18n.js";
import { parseLines, store } from "./state.js";

function parseNumberOrDefault(raw, fallback) {
  if (raw === "" || raw === null || raw === undefined) return fallback;
  return Number(raw);
}

export function serializeConfigForm(values) {
  const adminListen = String(values.admin_listen || "").trim();
  const hostLabel = String(values.host_label || "").trim();
  const maxMemRaw = String(values.max_memory_mb ?? "").trim();

  const cfg = {
    listen: String(values.listen || "127.0.0.1:42373").trim(),
    admin_listen: adminListen ? adminListen : null,
    default_cwd: String(values.default_cwd || "").trim(),
    shell: values.shell || "auto",
    mode: values.mode || "code",
    tool_surface: values.tool_surface || "split",
    allowed_hosts: parseLines(values.allowed_hosts || ""),
    protected_paths: parseLines(values.protected_paths || ""),
    advanced: {
      requests_per_minute: parseNumberOrDefault(values.requests_per_minute, 600),
      default_max_output_tokens: parseNumberOrDefault(values.default_max_output_tokens, 10000),
      terminal_idle_s: parseNumberOrDefault(values.terminal_idle_s, 1800),
      max_processes: parseNumberOrDefault(values.max_processes, 256),
      max_memory_mb: maxMemRaw ? Number(maxMemRaw) : null,
      durability: values.durability || "balanced",
      protect_sensitive_paths: Boolean(values.protect_sensitive_paths),
      protect_sensitive_reads: Boolean(values.protect_sensitive_reads),
      redact_secrets: Boolean(values.redact_secrets),
      telemetry: values.telemetry === "off" ? "off" : "local",
    },
  };
  if (values.dialect) cfg.advanced.dialect = String(values.dialect);
  if (values.prompt_style) cfg.advanced.prompt_style = String(values.prompt_style);
  if (hostLabel) cfg.host_label = hostLabel;
  return cfg;
}

function buildSelect(id, options, selected) {
  const sel = el(
    "select",
    { id },
    ...options.map((opt) => {
      const val = typeof opt === "string" ? opt : opt.value;
      const lbl = typeof opt === "string" ? opt : opt.label;
      return el("option", { value: val, selected: String(selected) === String(val) }, lbl);
    }),
  );
  sel.value = String(selected);
  return sel;
}

function fieldLabel(forId, text, keyCode = "") {
  if (!keyCode) return el("label", { for: forId }, text);
  return el(
    "label",
    { for: forId, class: "field-label-row" },
    el("span", "field-label-text", text),
    el("code", { class: "field-key", title: keyCode }, keyCode),
  );
}

function buildConfigCard(actions) {
  const data = store.configData;
  const cfg = data?.config || {};
  const adv = cfg.advanced || {};
  const detected = Array.isArray(data?.detected_shells) ? data.detected_shells : store.state?.detected_shells || [];
  const shellOpts = ["auto", ...new Set([...detected, cfg.shell].filter((s) => s && s !== "auto"))];

  const listenEl = el("input", { id: "cfg-listen", class: "mono", value: cfg.listen || "127.0.0.1:42373" });
  const adminEl = el("input", { id: "cfg-admin-listen", class: "mono", value: cfg.admin_listen || "", placeholder: t("留空禁用管理端口") });
  const cwdEl = el("input", { id: "cfg-default-cwd", class: "mono", value: cfg.default_cwd || "" });
  const shellEl = buildSelect("cfg-shell", shellOpts, cfg.shell || "auto");
  const modeEl = buildSelect("cfg-mode", ["code", "remote"], cfg.mode || "code");
  const surfaceEl = buildSelect("cfg-tool-surface", ["split", "unified"], cfg.tool_surface || "split");
  const labelEl = el("input", { id: "cfg-host-label", value: cfg.host_label || "", placeholder: t("可选主机标签") });
  const hostsEl = el("textarea", { id: "cfg-allowed-hosts", rows: "3", class: "mono compact-textarea", placeholder: t("每行一个反代域名或 IP") }, (cfg.allowed_hosts || []).join("\n"));
  const protectedEl = el("textarea", { id: "cfg-protected-paths", rows: "3", class: "mono compact-textarea", placeholder: t("每行一个受保护绝对路径") }, (cfg.protected_paths || []).join("\n"));

  const rpmEl = el("input", { id: "cfg-rpm", type: "number", value: String(adv.requests_per_minute ?? 600), min: "10", max: "10000" });
  const maxTokEl = el("input", { id: "cfg-max-tokens", type: "number", value: String(adv.default_max_output_tokens ?? 10000), min: "128", max: "50000" });
  const idleEl = el("input", { id: "cfg-terminal-idle", type: "number", value: String(adv.terminal_idle_s ?? 1800), min: "10" });
  const maxProcEl = el("input", { id: "cfg-max-processes", type: "number", value: String(adv.max_processes ?? 256) });
  const maxMemEl = el("input", { id: "cfg-max-memory", type: "number", value: adv.max_memory_mb != null ? String(adv.max_memory_mb) : "", placeholder: t("留空不限制") });
  const durEl = buildSelect("cfg-durability", ["balanced", "strict"], adv.durability || "balanced");
  const telEl = buildSelect(
    "cfg-telemetry",
    [
      { value: "local", label: t("local（默认本地 SQLite · 零外发）") },
      { value: "off", label: t("off（关闭遥测 · 零建库零落盘）") },
    ],
    adv.telemetry === "off" ? "off" : "local",
  );
  const dialectEl = buildSelect(
    "cfg-dialect",
    [
      { value: "auto", label: t("auto（按宿主自动适配方言）") },
      { value: "canonical", label: t("canonical（标准 Reach 参数面）") },
      { value: "claude_code", label: "claude_code" },
      { value: "codex", label: "codex" },
      { value: "antigravity", label: "antigravity" },
    ],
    adv.dialect || "auto",
  );
  const promptStyleEl = buildSelect(
    "cfg-prompt-style",
    [
      { value: "guided", label: t("guided（默认引导式编排提示）") },
      { value: "lean", label: t("lean（极简低 Token 提示面）") },
    ],
    adv.prompt_style || "guided",
  );
  const sensEl = el("input", { id: "cfg-protect-sensitive", type: "checkbox", checked: adv.protect_sensitive_paths !== false });
  const sensReadEl = el("input", { id: "cfg-protect-sensitive-reads", type: "checkbox", checked: Boolean(adv.protect_sensitive_reads) });
  const redactEl = el("input", { id: "cfg-redact-secrets", type: "checkbox", checked: Boolean(adv.redact_secrets) });

  const dirtyPill = el(
    "span",
    { id: "cfg-dirty-pill", class: "dirty-pill", hidden: true },
    el("span", "dot warn"),
    t("有未保存修改 · Ctrl+S 保存"),
  );
  const cleanHint = el("span", { id: "cfg-clean-hint", class: "settings-save-hint" }, t("Ctrl+S 快捷保存 · 自动备份 config.json.bak"));
  const statusWrap = el("div", { id: "cfg-save-status", class: "pill-list" }, dirtyPill, cleanHint);
  if (store.restartPending && store.restartChangedFields.length > 0) {
    statusWrap.append(
      pill(t("待重启生效：{fields}", { fields: store.restartChangedFields.join(", ") }), "warn"),
      button(t("立即重启生效"), "primary btn-sm", () => actions.onRestartCore?.(), { iconName: "power" }),
    );
  }

  let saveInFlight = false;
  const saveBtn = el("button", { id: "cfg-save-btn", type: "submit", class: "primary" }, t("保存 config.json"));
  const form = el(
    "form",
    {
      id: "config-form",
      onSubmit: async (e) => {
        e.preventDefault();
        if (saveInFlight || saveBtn.disabled) return;
        const epoch = store.authEpoch;
        saveInFlight = true;
        saveBtn.disabled = true;
        const payload = serializeConfigForm({
          listen: listenEl.value,
          admin_listen: adminEl.value,
          default_cwd: cwdEl.value,
          shell: shellEl.value,
          mode: modeEl.value,
          tool_surface: surfaceEl.value,
          host_label: labelEl.value,
          allowed_hosts: hostsEl.value,
          protected_paths: protectedEl.value,
          requests_per_minute: rpmEl.value,
          default_max_output_tokens: maxTokEl.value,
          terminal_idle_s: idleEl.value,
          max_processes: maxProcEl.value,
          max_memory_mb: maxMemEl.value,
          durability: durEl.value,
          telemetry: telEl.value,
          dialect: dialectEl.value,
          prompt_style: promptStyleEl.value,
          protect_sensitive_paths: sensEl.checked,
          protect_sensitive_reads: sensReadEl.checked,
          redact_secrets: redactEl.checked,
        });
        try {
          const res = await actions.onSaveConfig?.(payload);
          if (epoch !== store.authEpoch || !res) return;
          delete form.dataset.dirty;
          dirtyPill.hidden = true;
          cleanHint.hidden = false;
          if (res.restart_required) {
            showToast(t("配置已保存（变更：{fields}），请重启生效", { fields: (res.changed_fields || []).join(", ") }), "ok");
          } else {
            showToast(t("配置已保存（无字段变更）"), "ok");
          }
        } catch (err) {
          if (epoch === store.authEpoch) showToast(err.message || t("保存配置失败"), "err");
        } finally {
          saveInFlight = false;
          saveBtn.disabled = false;
        }
      },
    },
    el(
      "div",
      "config-section",
      el("div", "config-group-title", el("span", "config-group-idx", "01"), el("span", {}, t("网络监听与默认工作区"))),
      el(
        "div",
        "form-grid-3",
        el("div", "field", fieldLabel("cfg-listen", t("MCP 监听地址"), "listen"), listenEl),
        el("div", "field", fieldLabel("cfg-admin-listen", t("Admin 监听地址"), "admin_listen"), adminEl),
        el("div", "field", fieldLabel("cfg-host-label", t("主机标签"), "host_label"), labelEl),
      ),
      el("div", "field", fieldLabel("cfg-default-cwd", t("默认工作目录"), "default_cwd"), cwdEl),
    ),
    el(
      "div",
      "config-section",
      el("div", "config-group-title", el("span", "config-group-idx", "02"), el("span", {}, t("运行时与工具面"))),
      el(
        "div",
        "form-grid-3",
        el("div", "field", fieldLabel("cfg-shell", t("默认 Shell"), "shell"), shellEl),
        el("div", "field", fieldLabel("cfg-mode", t("默认模式"), "mode"), modeEl),
        el("div", "field", fieldLabel("cfg-tool-surface", t("工具暴露面"), "tool_surface"), surfaceEl),
      ),
    ),
    el(
      "div",
      "config-section",
      el("div", "config-group-title", el("span", "config-group-idx", "03"), el("span", {}, t("接入边界与路径防护"))),
      el(
        "div",
        "form-grid",
        el("div", "field", fieldLabel("cfg-allowed-hosts", t("允许的反代 Host"), "allowed_hosts"), hostsEl),
        el("div", "field", fieldLabel("cfg-protected-paths", t("受保护目录"), "protected_paths"), protectedEl),
      ),
    ),
    el(
      "details",
      { id: "cfg-advanced-accordion", class: "accordion accordion-subtle" },
      el(
        "summary",
        {},
        el("span", "accordion-summary-main", el("span", {}, t("高级设置 (advanced)")), el("span", "accordion-meta", t("配额 · 遥测方言 · 安全开关"))),
      ),
      el(
        "div",
        "adv-body",
        el("div", "adv-subhead", t("配额与资源限制")),
        el(
          "div",
          "form-grid-3",
          el("div", "field", fieldLabel("cfg-rpm", t("每分钟请求数"), "requests_per_minute"), rpmEl),
          el("div", "field", fieldLabel("cfg-max-tokens", t("最大输出 Token"), "default_max_output_tokens"), maxTokEl),
          el("div", "field", fieldLabel("cfg-terminal-idle", t("终端空闲超时（秒）"), "terminal_idle_s"), idleEl),
          el("div", "field", fieldLabel("cfg-max-processes", t("最大并发进程"), "max_processes"), maxProcEl),
          el("div", "field", fieldLabel("cfg-max-memory", t("单进程内存 (MB)"), "max_memory_mb"), maxMemEl),
          el("div", "field", fieldLabel("cfg-durability", t("持久化级别"), "durability"), durEl),
        ),
        el("div", "adv-subhead", t("遥测与方言调优")),
        el(
          "div",
          "form-grid-3",
          el(
            "div",
            "field",
            fieldLabel("cfg-telemetry", t("本地遥测模式"), "telemetry"),
            telEl,
            store.telemetryV2?.query?.env_forced_off
              ? pill(t("当前已被环境变量 REACH_TELEMETRY=off 强制关闭（零落盘）"), "warn")
              : null,
          ),
          el("div", "field", fieldLabel("cfg-dialect", t("工具方言叠加"), "dialect"), dialectEl),
          el("div", "field", fieldLabel("cfg-prompt-style", t("提示词风格"), "prompt_style"), promptStyleEl),
        ),
        el("div", "adv-subhead", t("安全防护开关")),
        el(
          "div",
          "settings-check-grid",
          el("label", "check-card", sensEl, el("span", "check-card-copy", el("strong", {}, t("启用敏感路径保护")), el("code", "check-card-key", "protect_sensitive_paths"))),
          el("label", "check-card", sensReadEl, el("span", "check-card-copy", el("strong", {}, t("启用敏感凭证读取拦截")), el("code", "check-card-key", "protect_sensitive_reads"))),
          el("label", "check-card", redactEl, el("span", "check-card-copy", el("strong", {}, t("启用输出流凭据自动脱敏")), el("code", "check-card-key", "redact_secrets"))),
        ),
      ),
    ),
    el(
      "div",
      "settings-save-bar",
      statusWrap,
      saveBtn,
    ),
  );
  const markDirty = () => {
    form.dataset.dirty = "1";
    dirtyPill.hidden = false;
    cleanHint.hidden = true;
  };
  form.addEventListener?.("input", markDirty);
  form.addEventListener?.("change", markDirty);

  return sectionCard(
    t("Reach Core 配置 (config.json)"),
    t("当前配置目录：{dir}。保存时自动备份 config.json.bak（支持 Ctrl+S 快捷保存）。", { dir: data?.home_dir || store.state?.home_dir || "--" }),
    [
      button(
        t("重新加载"),
        "quiet btn-sm",
        async () => {
          if (form.dataset.dirty === "1") {
            const ok = await confirmAction({
              title: t("有未保存的配置修改"),
              message: t("当前 config.json 表单有未保存的修改，重新加载将覆盖它们。确定继续？"),
              confirmLabel: t("丢弃并重载"),
              danger: true,
            });
            if (!ok) return;
          }
          actions.onReloadConfig?.();
        },
        { iconName: "refresh" },
      ),
    ],
    [form],
  );
}

function upgradePhaseTone(phase) {
  if (phase === "succeeded") return "ok";
  if (phase === "failed") return "err";
  if (phase === "rolled_back" || phase === "preparing" || phase === "swapping" || phase === "verifying") return "warn";
  return "";
}

function formatReleaseDate(iso) {
  const s = String(iso || "").trim();
  return /^\d{4}-\d{2}-\d{2}/.test(s) ? s.slice(0, 10) : "";
}

function safeGithubReleaseUrl(raw) {
  const s = String(raw || "").trim();
  return s.startsWith("https://github.com/") ? s : "";
}

function buildUpgradeCheckBox(actions) {
  const chk = store.upgradeCheck || { loading: false, data: null, error: "" };
  const loading = Boolean(chk.loading);
  const data = chk.data || null;
  const error = String(chk.error || "");
  const hasUpdate = Boolean(data?.update_available);
  const latestTag = data?.latest_tag || (data?.latest_version ? `v${data.latest_version}` : "");
  const dateStr = formatReleaseDate(data?.published_at);
  const releaseUrl = safeGithubReleaseUrl(data?.release_url);

  let boxClass = "upgrade-check-box";
  let statusText = t("尚未检查新版本");
  if (loading) {
    statusText = t("正在查询最新 Release...");
  } else if (error) {
    boxClass = "upgrade-check-box has-error";
    statusText = t("检查更新失败");
  } else if (hasUpdate) {
    boxClass = "upgrade-check-box has-update";
    statusText = t("发现新版本 {tag}", { tag: latestTag });
  } else if (data) {
    boxClass = "upgrade-check-box up-to-date";
    statusText = t("已是最新版本 {tag}", { tag: latestTag });
  }

  const checkBtnLabel = loading ? t("检查中...") : error ? t("重试") : data ? t("重新检查") : t("检查更新");
  const checkBtn = button(
    checkBtnLabel,
    "quiet btn-sm",
    () => actions.onCheckUpgrade?.({ force: Boolean(data || error) }),
    { id: "upgrade-check-btn", iconName: "refresh", disabled: loading },
  );

  const head = el(
    "div",
    "upgrade-check-head",
    el("span", "upgrade-check-status", el("span", "dot"), el("span", {}, statusText)),
    checkBtn,
  );

  const bodyNodes = [];
  if (error) {
    bodyNodes.push(el("p", "upgrade-error-line mono", error));
  } else if (data) {
    const metaItems = [];
    if (dateStr) metaItems.push(el("span", "mono", t("发布于 {date}", { date: dateStr })));
    if (releaseUrl) {
      metaItems.push(
        el(
          "a",
          { class: "upgrade-link", href: releaseUrl, target: "_blank", rel: "noopener noreferrer" },
          t("查看发布说明"),
          icon("arrowUpRight", "ico-xs"),
        ),
      );
    }
    if (metaItems.length > 0) bodyNodes.push(el("div", "upgrade-check-meta", ...metaItems));
  } else if (!loading) {
    bodyNodes.push(el("p", "upgrade-check-hint", t("仅在手动点击时查询 GitHub Releases，不静默外连。")));
  }

  return el("div", { id: "upgrade-check-wrap" }, el("div", boxClass, head, ...bodyNodes));
}

function buildUpgradeStages(up, busy) {
  const phase = String(up?.phase || "");
  const activePhases = ["preparing", "swapping", "verifying"];
  if (!busy && !activePhases.includes(phase)) return null;
  const idx = activePhases.indexOf(phase);
  const currentIdx = idx >= 0 ? idx : 0;
  const steps = [
    t("1. 下载校验"),
    t("2. 原子切换"),
    t("3. 健康验活"),
  ];
  return el(
    "div",
    "upgrade-stages",
    ...steps.map((label, i) => {
      const cls = i < currentIdx ? "upgrade-stage done" : i === currentIdx ? "upgrade-stage active" : "upgrade-stage";
      return el("span", cls, label);
    }),
  );
}

function buildUpgradeStatusSummary(actions) {
  const st = store.state || {};
  const up = st.upgrade_status || null;
  const slot = st.rollback_slot || null;
  const busy = Boolean(store.upgrading || st.upgrade_active);
  const nodes = [];

  const stages = buildUpgradeStages(up, busy);
  if (stages) nodes.push(stages);

  if (busy || up?.phase) {
    const pills = el("div", "pill-list");
    if (busy) pills.append(pill(t("升级/回滚执行中"), "warn"));
    if (up?.phase) {
      const opLbl = up.operation === "rollback" ? t("回滚") : t("升级");
      const target = up.to_version ? ` -> ${up.to_version}` : "";
      const mode = up.core_only ? " [core-only]" : "";
      pills.append(pill(t("最近{op}：{phase}{target}{mode}", { op: opLbl, phase: up.phase, target, mode }), upgradePhaseTone(up.phase)));
    }
    nodes.push(el("div", "upgrade-status-strip", pills));
  }

  if (up?.error) {
    nodes.push(el("p", "upgrade-error-line mono", t("最近错误：{err}", { err: up.error })));
  }

  if (st.rollback_available && slot) {
    const rbBtn = button(
      t("回滚至 v{v}", { v: slot.from_version }),
      "quiet btn-sm",
      async () => {
        if (rbBtn.disabled || store.restarting || store.upgrading) return;
        rbBtn.disabled = true;
        try {
          await actions.onRollbackCore?.({ core_only: Boolean($("upgrade-core-only")?.checked ?? true) });
        } finally {
          rbBtn.disabled = Boolean(store.upgrading || store.state?.upgrade_active);
        }
      },
      { id: "upgrade-rollback-btn", iconName: "rotate", disabled: busy },
    );
    nodes.push(
      el(
        "div",
        "upgrade-rollback-box",
        el(
          "div",
          "upgrade-rollback-copy",
          pill(t("可回滚至 v{v}{coreOnly}", { v: slot.from_version, coreOnly: slot.core_only ? " (core-only)" : "" }), "warn"),
        ),
        rbBtn,
      ),
    );
  }

  return el("div", { id: "settings-upgrade-status-wrap", class: "stack", hidden: nodes.length === 0 }, ...nodes);
}

function syncUpgradeSubmitButton(btn) {
  const busy = Boolean(store.upgrading || store.state?.upgrade_active);
  const data = store.upgradeCheck?.data || null;
  const hasUpdate = Boolean(data?.update_available);
  const latestTag = data?.latest_tag || (data?.latest_version ? `v${data.latest_version}` : "");
  btn.disabled = busy;
  btn.className = hasUpdate ? "primary upgrade-submit-full" : "quiet upgrade-submit-full";
  btn.textContent = hasUpdate ? t("一键升级到 {tag}", { tag: latestTag }) : t("升级至最新 Release");
}

function buildUpgradeCard(actions) {
  const st = store.state || {};
  const verEl = el("input", {
    id: "upgrade-version-input",
    class: "mono",
    placeholder: t("留空自动获取最新 Release，如 v0.4.16"),
  });
  const coreOnlyEl = el("input", {
    id: "upgrade-core-only",
    type: "checkbox",
    checked: true,
  });
  const submitBtn = el("button", { id: "upgrade-submit-btn", type: "submit" });
  syncUpgradeSubmitButton(submitBtn);

  const form = el(
    "form",
    {
      id: "upgrade-form",
      onSubmit: async (e) => {
        e.preventDefault();
        if (submitBtn.disabled || store.restarting || store.upgrading) return;
        submitBtn.disabled = true;
        const manualVersion = String(verEl.value || "").trim();
        const detectedTag = store.upgradeCheck?.data?.update_available
          ? String(store.upgradeCheck.data.latest_tag || "").trim()
          : "";
        const payload = { core_only: Boolean(coreOnlyEl.checked) };
        if (manualVersion) payload.version = manualVersion;
        else if (detectedTag) payload.version = detectedTag;
        try {
          await actions.onUpgradeCore?.(payload);
        } finally {
          syncUpgradeSubmitButton(submitBtn);
        }
      },
    },
    buildUpgradeCheckBox(actions),
    buildUpgradeStatusSummary(actions),
    el(
      "label",
      "checkbox-row upgrade-core-toggle",
      coreOnlyEl,
      el("span", {}, t("仅升级 Reach Core（保持隧道不断线）")),
    ),
    submitBtn,
    el(
      "details",
      { id: "upgrade-custom-ver", class: "upgrade-custom-ver" },
      el("summary", {}, t("指定版本标签（可选）")),
      el("div", "upgrade-custom-body", el("div", "field", el("label", { for: "upgrade-version-input" }, t("目标版本标签")), verEl)),
    ),
    el("p", "upgrade-footnote", t("下载校验并预检新版二进制后原子切换，失败自动回滚。")),
  );

  return sectionCard(
    t("版本与升级"),
    t("按需检测 GitHub Release · SHA-256 强制校验"),
    [pill(`v${st.version || "--"}`, "ok")],
    [form],
  );
}

export function renderSettingsTab(actions = {}, { fromPoll = false, force = false } = {}) {
  const root = $("panel-settings");
  if (!root) return;
  const prevAdvOpen = Boolean($("cfg-advanced-accordion")?.open);
  const prevCustomVerOpen = Boolean($("upgrade-custom-ver")?.open);
  // Preserve mounted #config-form & #upgrade-form drafts across background polls and update checks.
  const existingForm = $("config-form");
  const isDirty = existingForm?.dataset?.dirty === "1";
  if ((fromPoll || (!force && isDirty)) && existingForm) {
    const checkWrap = $("upgrade-check-wrap");
    if (checkWrap) {
      const freshCheck = buildUpgradeCheckBox(actions);
      checkWrap.replaceChildren(...freshCheck.children);
    }
    const upStatusWrap = $("settings-upgrade-status-wrap");
    if (upStatusWrap) {
      const fresh = buildUpgradeStatusSummary(actions);
      upStatusWrap.hidden = fresh.hidden;
      upStatusWrap.replaceChildren(...fresh.children);
    }
    const submitBtn = $("upgrade-submit-btn");
    if (submitBtn) syncUpgradeSubmitButton(submitBtn);
    return;
  }
  const configCard = buildConfigCard(actions);
  const upgradeCard = buildUpgradeCard(actions);
  root.replaceChildren(
    el(
      "div",
      "settings-layout",
      el("div", "settings-main", configCard),
      el("aside", "settings-aside", upgradeCard),
    ),
  );
  if (prevAdvOpen && $("cfg-advanced-accordion")) $("cfg-advanced-accordion").open = true;
  if (prevCustomVerOpen && $("upgrade-custom-ver")) $("upgrade-custom-ver").open = true;
}
