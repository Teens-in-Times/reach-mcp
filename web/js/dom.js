// Safe DOM construction helpers, custom confirm modal, toast, and clipboard/download utilities.
import { icon } from "./icons.js";
import { t } from "./i18n.js";

export function $(id, doc = globalThis.document) {
  return doc ? doc.getElementById(id) : null;
}

export function el(tag, attrs = {}, ...children) {
  const doc = globalThis.document;
  const node = doc.createElement(tag);
  if (typeof attrs === "string") {
    if (attrs) node.className = attrs;
  } else if (attrs && typeof attrs === "object") {
    for (const [k, v] of Object.entries(attrs)) {
      if (v === undefined || v === null || v === false) continue;
      if (k === "class" || k === "className") {
        node.className = String(v);
      } else if (k === "text") {
        node.textContent = String(v);
      } else if (k === "value") {
        node.value = String(v);
      } else if (k === "checked") {
        node.checked = Boolean(v);
      } else if (k === "disabled") {
        node.disabled = Boolean(v);
      } else if (k === "hidden") {
        node.hidden = Boolean(v);
      } else if (k.startsWith("on") && typeof v === "function") {
        node.addEventListener(k.slice(2).toLowerCase(), v);
      } else {
        node.setAttribute(k, v === true ? "" : String(v));
      }
    }
  }
  for (const child of children) {
    if (child === null || child === undefined || child === false) continue;
    if (typeof child === "string" || typeof child === "number") {
      node.append(doc.createTextNode(String(child)));
    } else {
      node.append(child);
    }
  }
  return node;
}

export function pill(text, tone = "") {
  return el("span", tone ? `pill ${tone}` : "pill", text);
}

export function pillDot(text, tone = "", pulse = false) {
  return el(
    "span",
    tone ? `pill ${tone}` : "pill",
    el("span", pulse ? "dot pulse" : "dot"),
    text,
  );
}

export function button(label, className, onClick, extra = {}) {
  const { iconName, ...rest } = extra || {};
  return el(
    "button",
    { type: "button", class: className, onClick, ...rest },
    iconName ? icon(iconName, "btn-icon") : null,
    label,
  );
}

export function emptyBox(message) {
  return el("div", "empty", message);
}

export function statCard(label, value, sub = "", opts = {}) {
  const { iconName, tone = "", onClick } = opts || {};
  const classes = ["stat-card", tone ? `tone-${tone}` : "", onClick ? "interactive" : ""].filter(Boolean).join(" ");
  const attrs = onClick ? { class: classes, role: "button", tabindex: "0", onClick } : { class: classes };
  if (onClick) {
    attrs.onKeydown = (e) => {
      if (e.key === "Enter" || e.key === " ") {
        e.preventDefault();
        onClick(e);
      }
    };
  }
  return el(
    "div",
    attrs,
    el(
      "div",
      "stat-head",
      el("span", "meta-label", label),
      iconName ? el("span", tone ? `stat-icon ${tone}` : "stat-icon", icon(iconName, "ico")) : null,
    ),
    el("div", "stat-value", String(value)),
    sub || onClick
      ? el(
          "div",
          "stat-foot",
          sub ? el("span", "stat-sub", sub) : el("span", "stat-sub", ""),
          onClick ? el("span", "stat-jump", icon("arrowUpRight", "ico")) : null,
        )
      : null,
  );
}

export function sectionCard(title, subtitle, actions = [], bodyNodes = []) {
  const head = el(
    "div",
    "section-heading",
    el("div", {}, el("h2", {}, title), subtitle ? el("p", "muted small", subtitle) : null),
    actions.length > 0 ? el("div", "section-actions", ...actions) : null,
  );
  return el("div", "section", head, ...bodyNodes);
}

export function openDialog(id) {
  const dlg = $(id);
  if (!dlg) return;
  if (typeof dlg.showModal === "function") {
    if (!dlg.open) dlg.showModal();
  } else {
    dlg.open = true;
    dlg.hidden = false;
  }
}

export function closeDialog(id) {
  const dlg = $(id);
  if (!dlg) return;
  if (typeof dlg.close === "function" && dlg.open) {
    dlg.close();
  } else {
    dlg.open = false;
  }
}

export function segBar(items, activeId, onChange) {
  let current = activeId;
  const btns = items.map((item) =>
    el(
      "button",
      {
        type: "button",
        class: "seg-btn",
        "data-seg-id": item.id,
        "aria-pressed": String(item.id === current),
        onClick: () => {
          current = item.id;
          for (const b of btns) b.setAttribute("aria-pressed", String(b.getAttribute("data-seg-id") === current));
          onChange?.(current);
        },
      },
      item.label,
    ),
  );
  return el("div", "seg-bar", ...btns);
}

export function dataTable(headers, rows) {
  const thead = el("thead", {}, el("tr", {}, ...headers.map((h) => el("th", {}, h))));
  const tbody = el("tbody", {}, ...rows);
  return el("div", "data-table-wrap", el("table", "data-table", thead, tbody));
}

let activeConfirmCancel = null;

export function confirmAction({
  title = t("确认操作"),
  message = t("确定要继续此操作吗？"),
  confirmLabel = t("确认"),
  danger = true,
} = {}) {
  const dlg = $("confirm-dialog");
  const okBtn = $("confirm-ok-btn");
  const cancelBtn = $("confirm-cancel-btn");
  const closeBtn = $("confirm-close-btn");
  if (!dlg || !okBtn || !cancelBtn) return Promise.resolve(true);

  if (activeConfirmCancel) {
    const prev = activeConfirmCancel;
    activeConfirmCancel = null;
    prev();
  }

  if ($("confirm-dialog-title")) $("confirm-dialog-title").textContent = title;
  if ($("confirm-dialog-message")) $("confirm-dialog-message").textContent = message;
  okBtn.textContent = confirmLabel;
  okBtn.className = danger ? "danger" : "primary";

  return new Promise((resolve) => {
    let settled = false;
    const finish = (answer) => {
      if (settled) return;
      settled = true;
      if (activeConfirmCancel === cancelPrev) activeConfirmCancel = null;
      okBtn.onclick = null;
      cancelBtn.onclick = null;
      if (closeBtn) closeBtn.onclick = null;
      dlg.oncancel = null;
      closeDialog("confirm-dialog");
      resolve(answer);
    };
    const cancelPrev = () => finish(false);
    activeConfirmCancel = cancelPrev;
    okBtn.onclick = () => finish(true);
    cancelBtn.onclick = () => finish(false);
    if (closeBtn) closeBtn.onclick = () => finish(false);
    dlg.oncancel = (e) => {
      e.preventDefault();
      finish(false);
    };
    openDialog("confirm-dialog");
  });
}

let toastTimer = null;

export function showToast(message, tone = "") {
  const box = $("toast");
  if (!box) return;
  box.className = tone ? `toast ${tone}` : "toast";
  box.textContent = String(message || "");
  box.hidden = false;
  if (toastTimer) clearTimeout(toastTimer);
  toastTimer = setTimeout(() => {
    box.hidden = true;
  }, 3200);
}

export async function copyText(text, successMsg = t("已复制到剪贴板")) {
  const str = String(text || "");
  if (globalThis.navigator?.clipboard?.writeText) {
    try {
      await globalThis.navigator.clipboard.writeText(str);
      showToast(successMsg, "ok");
      return true;
    } catch {
      // Fall through to the legacy selection-based copy path.
    }
  }
  try {
    const doc = globalThis.document;
    if (doc?.body?.append && typeof doc.execCommand === "function") {
      const proxy = el("textarea", { class: "clipboard-proxy", readonly: true, value: str });
      doc.body.append(proxy);
      proxy.focus?.();
      proxy.select?.();
      const copied = doc.execCommand("copy");
      proxy.remove?.();
      if (copied) {
        showToast(successMsg, "ok");
        return true;
      }
    }
  } catch {
    // Ignore selection copy errors and fall through to the failure notice.
  }
  showToast(t("复制失败，请手动选择复制"), "err");
  return false;
}

export function downloadText(filename, content) {
  if (typeof Blob === "undefined" || typeof URL === "undefined" || !URL.createObjectURL) {
    showToast(t("当前环境不支持直接下载"), "err");
    return false;
  }
  const blob = new Blob([String(content || "")], { type: "text/plain;charset=utf-8" });
  const href = URL.createObjectURL(blob);
  const a = el("a", { href, download: filename, hidden: true });
  globalThis.document.body?.append?.(a);
  a.click();
  a.remove?.();
  setTimeout(() => URL.revokeObjectURL(href), 1500);
  showToast(t("已导出 {name}", { name: filename }), "ok");
  return true;
}
