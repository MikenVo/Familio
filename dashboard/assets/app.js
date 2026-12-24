"use strict";

/* ============================================================================
 * Familio Parent Web Dashboard — Mobile-First Vanilla ES6 JS
 * - 100% XSS-safe (zero innerHTML; strict DOM builder using textContent only)
 * - Same-origin Cookie (ogk_session) + X-CSRF-Token on all write requests
 * - Real-time WSS /api/v1/ws/parent with exponential backoff + 7s fallback poll
 * ============================================================================ */

const TABS = [
  { id: "overview", label: "Tổng quan", short: "Tổng quan", icon: "⌂" },
  { id: "devices", label: "Thiết bị", short: "Thiết bị", icon: "💻" },
  { id: "schedule", label: "Thời gian", short: "Lịch", icon: "⏱" },
  { id: "filters", label: "Ứng dụng & Web", short: "Lọc", icon: "🛡" },
  { id: "requests", label: "Yêu cầu thêm giờ", short: "Yêu cầu", icon: "✉", badgeKey: "requests" },
  { id: "reports", label: "Báo cáo", short: "Báo cáo", icon: "📊" },
  { id: "security", label: "Bảo mật & Thông báo", short: "Bảo mật", icon: "🔔", badgeKey: "security" },
];

const DAYS_VI = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "Chủ nhật"];
const DAYS_SHORT = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];

const DNS_CATEGORIES = [
  { key: "education", label: "Giáo dục" },
  { key: "entertainment", label: "Giải trí phù hợp lứa tuổi" },
  { key: "social_media", label: "Mạng xã hội" },
  { key: "games", label: "Trò chơi trực tuyến" },
  { key: "inappropriate", label: "Không phù hợp lứa tuổi" },
  { key: "uncategorized", label: "Chưa phân loại" },
];

const SECURITY_EVENT_TYPES = new Set([
  "clock_tamper",
  "uninstall_requested",
  "security_alert",
  "blocked_app",
  "blocked_domain",
  "device_revoked",
]);

const state = {
  user: null,
  csrfToken: "",
  children: [],
  selectedChildId: null,
  activeTab: "overview",
  selectedDay: 0,
  devices: [],
  rewardTasks: [],
  policy: null,
  policyDraft: null,
  policySavedNotice: "",
  unlockRequests: [],
  reports: null,
  auditLogs: [],
  notifications: [],
  unreadSecurity: 0,
  wsConnected: false,
  wsSocket: null,
  wsBackoffMs: 1000,
  wsReconnectTimer: null,
  fallbackPollTimer: null,
  lockoutTimer: null,
  pairTimers: [],
  pauseTickTimer: null,
};

// ---------------------------------------------------------------------------
// Safe DOM Builder (ZERO innerHTML anywhere)
// ---------------------------------------------------------------------------

function clearNode(node) {
  while (node.firstChild) {
    node.removeChild(node.firstChild);
  }
}

function el(tag, attrs, children) {
  const node = document.createElement(tag);
  if (attrs) {
    for (const [key, val] of Object.entries(attrs)) {
      if (val === undefined || val === null || val === false) continue;
      if (key === "className") {
        node.className = String(val);
      } else if (key === "text") {
        node.textContent = String(val);
      } else if (key === "style" && typeof val === "object") {
        for (const [sk, sv] of Object.entries(val)) {
          node.style[sk] = String(sv);
        }
      } else if (key.startsWith("on") && typeof val === "function") {
        node.addEventListener(key.slice(2).toLowerCase(), val);
      } else if (key === "checked" || key === "disabled" || key === "selected" || key === "readOnly" || key === "required") {
        node[key] = Boolean(val);
      } else if (key === "value") {
        node.value = String(val);
      } else {
        node.setAttribute(key, String(val));
      }
    }
  }
  if (children !== undefined && children !== null) {
    const list = Array.isArray(children) ? children : [children];
    for (const child of list) {
      if (child === undefined || child === null || child === false) continue;
      if (typeof child === "string" || typeof child === "number") {
        node.appendChild(document.createTextNode(String(child)));
      } else {
        node.appendChild(child);
      }
    }
  }
  return node;
}

function isReadOnly() {
  return Boolean(state.user && state.user.role === "child-view");
}

function formatDuration(seconds) {
  const s = Math.max(0, Math.round(Number(seconds) || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  if (h > 0 && m > 0) return `${h}g ${m}p`;
  if (h > 0) return `${h} giờ`;
  return `${m} phút`;
}

function formatTime(ts) {
  if (!ts) return "Chưa có dữ liệu";
  const d = new Date(Number(ts) * 1000);
  if (Number.isNaN(d.getTime())) return "Chưa có dữ liệu";
  const pad = (n) => String(n).padStart(2, "0");
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function slotLabel(idx) {
  const h = Math.floor(idx / 2);
  const m = idx % 2 === 0 ? "00" : "30";
  return `${String(h).padStart(2, "0")}:${m}`;
}

function isDeviceOnline(dev) {
  if (!dev || dev.status !== "ACTIVE") return false;
  if (!dev.last_heartbeat_at) return false;
  return Date.now() / 1000 - Number(dev.last_heartbeat_at) <= 180;
}

function getDeviceDisplayName(dev) {
  if (!dev) return "";
  return String(dev.display_name || dev.device_name || dev.hostname || dev.device_id || "").trim();
}

function getPauseRemainingSec(dev) {
  if (!dev) return 0;
  const until = Number(dev.pause_until || 0);
  if (!until) return 0;
  return Math.max(0, Math.ceil(until - Date.now() / 1000));
}

function isDevicePaused(dev) {
  return Boolean(dev && dev.status === "ACTIVE" && getPauseRemainingSec(dev) > 0);
}

function formatCountdown(seconds) {
  const s = Math.max(0, Math.ceil(Number(seconds) || 0));
  const h = Math.floor(s / 3600);
  const m = Math.floor((s % 3600) / 60);
  const rem = s % 60;
  if (h > 0) return `${h}g ${String(m).padStart(2, "0")}p`;
  return `${String(m).padStart(2, "0")}:${String(rem).padStart(2, "0")}`;
}

function renderEmptyChildState(container) {
  const actions = [];
  if (!isReadOnly()) {
    actions.push(
      el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "+ Thêm thiết bị",
        onClick: openEnrollModal,
      }),
      el("button", {
        type: "button",
        className: "btn btn-secondary",
        text: "+ Tạo hồ sơ trẻ",
        onClick: openAddChildModal,
      })
    );
  }
  container.appendChild(
    el("section", { className: "card empty-state stack-md" }, [
      el("div", { className: "empty-icon", text: "👨‍👩‍👧‍👦" }),
      el("h3", { className: "card-title", style: { margin: "0" }, text: "Chưa có hồ sơ trẻ nào" }),
      el("p", {
        className: "hint",
        text: "Bắt đầu thật nhanh: bấm \"+ Thêm thiết bị\", nhập tên bé và nhận ngay mã ghép đôi 8 ký tự cho máy tính của con.",
      }),
      actions.length > 0 ? el("div", { className: "row-wrap", style: { justifyContent: "center" } }, actions) : null,
    ])
  );
}

function deepClone(obj) {
  return JSON.parse(JSON.stringify(obj));
}

// ---------------------------------------------------------------------------
// API Client (Cookie + X-CSRF-Token + 401/409/429 Handling)
// ---------------------------------------------------------------------------

class ApiError extends Error {
  constructor(status, code, message, retryAfter) {
    super(message || code || `HTTP ${status}`);
    this.status = status;
    this.code = code || "HTTP_ERROR";
    this.retryAfter = Number(retryAfter) || 0;
  }
}

async function apiRequest(path, options) {
  const opts = options || {};
  const method = (opts.method || "GET").toUpperCase();
  const headers = { Accept: "application/json" };
  let body = undefined;

  if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    body = JSON.stringify(opts.body);
  }
  if (["POST", "PUT", "PATCH", "DELETE"].includes(method) && state.csrfToken) {
    headers["X-CSRF-Token"] = state.csrfToken;
  }

  const resp = await fetch(path, {
    method,
    headers,
    body,
    credentials: "same-origin",
  });

  const retryAfter = Number(resp.headers.get("Retry-After") || "0");
  let data = null;
  const contentType = resp.headers.get("content-type") || "";
  if (contentType.includes("application/json")) {
    try {
      data = await resp.json();
    } catch {
      data = null;
    }
  }

  if (!resp.ok) {
    const code = (data && data.error_code) || `HTTP_${resp.status}`;
    const msg = (data && data.message) || `Lỗi máy chủ (${resp.status})`;
    if (resp.status === 401 && !opts.skipAuthRedirect) {
      handleSessionExpired("Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.");
    }
    throw new ApiError(resp.status, code, msg, retryAfter);
  }
  return data;
}

// ---------------------------------------------------------------------------
// Floating Safe-Area Toast & Modal Dialog
// ---------------------------------------------------------------------------

function showToast(title, message, category, targetTab) {
  const container = document.getElementById("toast-container");
  if (!container) return;

  const closeBtn = el("button", {
    type: "button",
    className: "icon-btn",
    style: { minWidth: "32px", minHeight: "32px", fontSize: "16px" },
    "aria-label": "Đóng thông báo",
    text: "×",
    onClick: () => toastEl.remove(),
  });

  const toastEl = el("div", { className: `toast ${category || "activity"}` }, [
    el("div", { className: "toast-head" }, [
      el("span", { className: "toast-title", text: title }),
      closeBtn,
    ]),
    el("div", { className: "toast-msg", text: message }),
  ]);

  if (targetTab) {
    toastEl.addEventListener("click", (ev) => {
      if (ev.target === closeBtn) return;
      switchTab(targetTab);
      toastEl.remove();
    });
  }

  container.appendChild(toastEl);
  while (container.children.length > 4) {
    container.removeChild(container.firstChild);
  }
  window.setTimeout(() => {
    if (toastEl.parentNode) toastEl.remove();
  }, 6000);
}

function closeModal() {
  for (const tid of state.pairTimers) {
    window.clearInterval(tid);
  }
  state.pairTimers = [];
  const backdrop = document.getElementById("modal-backdrop");
  if (backdrop) backdrop.classList.add("hidden");
  clearNode(document.getElementById("modal-body"));
  clearNode(document.getElementById("modal-footer"));
}

function openModal(title, bodyNodes, footerNodes) {
  closeModal();
  document.getElementById("modal-title").textContent = title;
  const bodyEl = document.getElementById("modal-body");
  const footEl = document.getElementById("modal-footer");
  const bList = Array.isArray(bodyNodes) ? bodyNodes : [bodyNodes];
  for (const n of bList) {
    if (n) bodyEl.appendChild(n);
  }
  const fList = Array.isArray(footerNodes) ? footerNodes : [footerNodes];
  for (const n of fList) {
    if (n) footEl.appendChild(n);
  }
  document.getElementById("modal-backdrop").classList.remove("hidden");
}

function openConfirmModal(title, message, confirmLabel, danger, onConfirm) {
  const cancelBtn = el("button", {
    type: "button",
    className: "btn btn-outline",
    text: "Hủy",
    onClick: closeModal,
  });
  const okBtn = el("button", {
    type: "button",
    className: danger ? "btn btn-danger" : "btn btn-primary",
    text: confirmLabel,
    onClick: async () => {
      okBtn.disabled = true;
      try {
        await onConfirm();
        closeModal();
      } catch (err) {
        okBtn.disabled = false;
        showToast("Thao tác thất bại", err.message || "Không thể thực hiện yêu cầu.", "security");
      }
    },
  });
  openModal(title, el("p", { text: message, style: { margin: "0" } }), [cancelBtn, okBtn]);
}

// ---------------------------------------------------------------------------
// Real-time WebSocket (/api/v1/ws/parent) + Backoff + 7s Fallback Polling
// ---------------------------------------------------------------------------

function updateWsIndicator() {
  const desktop = document.getElementById("ws-pill-desktop");
  const mobile = document.getElementById("ws-pill-mobile");
  const text = state.wsConnected ? "Trực tiếp (WS)" : "Dự phòng (7s)";
  if (desktop) {
    desktop.className = `ws-pill ${state.wsConnected ? "online" : "offline"}`;
    const lbl = desktop.querySelector(".ws-label");
    if (lbl) lbl.textContent = text;
  }
  if (mobile) {
    mobile.className = `ws-mini ${state.wsConnected ? "online" : "offline"}`;
    mobile.textContent = text;
  }
}

function stopFallbackPolling() {
  if (state.fallbackPollTimer) {
    window.clearInterval(state.fallbackPollTimer);
    state.fallbackPollTimer = null;
  }
}

function startFallbackPolling() {
  if (state.fallbackPollTimer || !state.user) return;
  state.fallbackPollTimer = window.setInterval(() => {
    if (!state.wsConnected && state.user && !document.hidden) {
      refreshSelectedChildData(true);
    }
  }, 7000);
}

function disconnectWs() {
  if (state.wsReconnectTimer) {
    window.clearTimeout(state.wsReconnectTimer);
    state.wsReconnectTimer = null;
  }
  stopFallbackPolling();
  if (state.wsSocket) {
    try {
      state.wsSocket.onclose = null;
      state.wsSocket.close(1000);
    } catch {
      // ignore close errors
    }
    state.wsSocket = null;
  }
  state.wsConnected = false;
  updateWsIndicator();
}

function connectWs() {
  if (!state.user) return;
  if (state.wsSocket && (state.wsSocket.readyState === WebSocket.OPEN || state.wsSocket.readyState === WebSocket.CONNECTING)) {
    return;
  }
  const proto = window.location.protocol === "https:" ? "wss:" : "ws:";
  const wsUrl = `${proto}//${window.location.host}/api/v1/ws/parent`;

  let ws;
  try {
    ws = new WebSocket(wsUrl);
  } catch {
    scheduleWsReconnect();
    return;
  }
  state.wsSocket = ws;

  ws.onopen = () => {
    state.wsConnected = true;
    state.wsBackoffMs = 1000;
    stopFallbackPolling();
    updateWsIndicator();
  };

  ws.onmessage = (evt) => {
    let msg;
    try {
      msg = JSON.parse(evt.data);
    } catch {
      return;
    }
    if (msg.msg_type === "EVENT") {
      handleRealtimeEvent(msg);
    }
  };

  ws.onerror = () => {
    // onclose will handle reconnect
  };

  ws.onclose = (evt) => {
    state.wsSocket = null;
    state.wsConnected = false;
    updateWsIndicator();
    if (evt.code === 4001) {
      handleSessionExpired("Phiên đăng nhập hết hạn. Vui lòng đăng nhập lại.");
      return;
    }
    if (state.user) {
      startFallbackPolling();
      scheduleWsReconnect();
    }
  };
}

function scheduleWsReconnect() {
  if (!state.user || state.wsReconnectTimer) return;
  const jitter = 0.85 + Math.random() * 0.3;
  const delay = Math.min(30000, Math.round(state.wsBackoffMs * jitter));
  state.wsBackoffMs = Math.min(30000, state.wsBackoffMs * 2);
  state.wsReconnectTimer = window.setTimeout(() => {
    state.wsReconnectTimer = null;
    connectWs();
  }, delay);
}

function handleRealtimeEvent(msg) {
  const eventType = String(msg.event || "activity");
  const category = String(msg.category || (SECURITY_EVENT_TYPES.has(eventType) ? "security" : "activity"));
  const title = String(msg.title || "Cập nhật từ thiết bị trẻ");
  const message = String(msg.message || "");
  const ts = Number(msg.ts) || Math.floor(Date.now() / 1000);

  const item = {
    id: `${ts}-${Math.random().toString(36).slice(2, 8)}`,
    event: eventType,
    category,
    title,
    message,
    ts,
    read: false,
    child_id: msg.child_id,
    device_id: msg.device_id,
  };
  state.notifications.unshift(item);
  if (state.notifications.length > 80) {
    state.notifications.length = 80;
  }
  if (category === "security" || SECURITY_EVENT_TYPES.has(eventType)) {
    state.unreadSecurity += 1;
  }

  let targetTab = "security";
  if (eventType === "unlock_request") targetTab = "requests";
  else if (
    ["device_enrolled", "device_online", "device_offline", "device_updated", "device_paused", "device_resumed", "locked", "unlocked", "command_ack"].includes(
      eventType
    )
  ) {
    targetTab = "devices";
  } else if (["child_created", "child_updated", "child_deleted", "reward_task_created", "reward_task_completed", "reward_task_deleted"].includes(eventType)) {
    targetTab = "overview";
  }

  showToast(title, message, category, targetTab);
  renderNavigation();
  if (["child_created", "child_updated", "child_deleted", "device_enrolled", "device_updated"].includes(eventType)) {
    loadChildrenAndData();
  } else {
    refreshSelectedChildData(true);
  }
}

// ---------------------------------------------------------------------------
// Data Loading & Navigation
// ---------------------------------------------------------------------------

function getBadgeCount(badgeKey) {
  if (badgeKey === "requests") {
    return state.unlockRequests.filter((r) => r.status === "PENDING").length;
  }
  if (badgeKey === "security") {
    return state.notifications.filter((n) => !n.read).length;
  }
  return 0;
}

function renderNavigation() {
  const desktopNav = document.getElementById("desktop-nav");
  const mobileNav = document.getElementById("mobile-nav");
  clearNode(desktopNav);
  clearNode(mobileNav);

  for (const tab of TABS) {
    const count = tab.badgeKey ? getBadgeCount(tab.badgeKey) : 0;
    const badgeText = count > 99 ? "99+" : count > 0 ? String(count) : "";

    const makeBtn = (isMobile) => {
      const children = [
        el("span", { className: "nav-icon", text: tab.icon }),
        el("span", { className: "nav-text", text: isMobile ? tab.short : tab.label }),
      ];
      if (badgeText) {
        children.push(el("span", { className: "nav-badge", text: badgeText }));
      }
      return el(
        "button",
        {
          type: "button",
          className: `nav-item${state.activeTab === tab.id ? " active" : ""}`,
          onClick: () => switchTab(tab.id),
        },
        children
      );
    };

    desktopNav.appendChild(makeBtn(false));
    mobileNav.appendChild(makeBtn(true));
  }
}

function renderChildSelector() {
  const sel = document.getElementById("child-selector");
  clearNode(sel);
  if (state.children.length === 0) {
    sel.appendChild(el("option", { value: "", text: "Chưa có hồ sơ trẻ" }));
    return;
  }
  for (const child of state.children) {
    sel.appendChild(
      el("option", {
        value: String(child.child_id),
        text: child.name,
        selected: child.child_id === state.selectedChildId,
      })
    );
  }
}

function switchTab(tabId) {
  state.activeTab = tabId;
  const tabMeta = TABS.find((t) => t.id === tabId);
  document.getElementById("page-title").textContent = tabMeta ? tabMeta.label : "Familio";
  renderNavigation();
  renderCurrentTab();
  window.scrollTo({ top: 0, behavior: "instant" });
}

async function loadChildrenAndData() {
  const data = await apiRequest("/api/v1/web/children");
  state.children = data.children || [];
  if (!state.children.some((c) => c.child_id === state.selectedChildId)) {
    state.selectedChildId = state.children.length > 0 ? state.children[0].child_id : null;
  }
  renderChildSelector();
  await refreshSelectedChildData(false);
}

async function refreshSelectedChildData(silent) {
  if (!state.selectedChildId) {
    state.devices = [];
    state.rewardTasks = [];
    state.policy = null;
    state.policyDraft = null;
    state.unlockRequests = [];
    state.reports = null;
    state.auditLogs = [];
    renderNavigation();
    renderCurrentTab();
    return;
  }

  const cid = state.selectedChildId;
  try {
    const [devRes, polRes, reqRes, repRes, audRes, taskRes] = await Promise.all([
      apiRequest(`/api/v1/web/children/${cid}/devices`),
      apiRequest(`/api/v1/web/children/${cid}/policy`),
      apiRequest(`/api/v1/web/children/${cid}/unlock-requests`),
      apiRequest(`/api/v1/web/children/${cid}/reports?days=7`),
      apiRequest(`/api/v1/web/children/${cid}/audit-logs?limit=50&offset=0`),
      apiRequest(`/api/v1/web/children/${cid}/tasks`),
    ]);
    state.devices = devRes.devices || [];
    state.rewardTasks = taskRes.tasks || [];
    const prevVersion = state.policy ? state.policy.policy_version : null;
    state.policy = polRes;
    if (!state.policyDraft || prevVersion !== polRes.policy_version || state.policyDraft.child_id !== cid) {
      state.policyDraft = deepClone(polRes);
    }
    state.unlockRequests = reqRes.unlock_requests || [];
    state.reports = repRes;
    state.auditLogs = audRes.audit_logs || [];
    syncPauseCountdownTimer();
    renderNavigation();
    renderCurrentTab();
  } catch (err) {
    if (!silent && err.status !== 401) {
      showToast("Không thể tải dữ liệu", err.message, "security");
    }
  }
}

function syncPauseCountdownTimer() {
  const anyPaused = state.devices.some(isDevicePaused);
  if (anyPaused && !state.pauseTickTimer) {
    state.pauseTickTimer = window.setInterval(() => {
      const nodes = document.querySelectorAll("[data-pause-until]");
      let stillActive = false;
      nodes.forEach((node) => {
        const until = Number(node.getAttribute("data-pause-until") || "0");
        const rem = Math.max(0, Math.ceil(until - Date.now() / 1000));
        if (rem > 0) {
          stillActive = true;
          const prefix = node.getAttribute("data-pause-prefix") || "Đang tạm nghỉ · còn ";
          node.textContent = `${prefix}${formatCountdown(rem)}`;
        } else {
          node.textContent = "Tạm nghỉ đã hết hạn — đang khôi phục…";
        }
      });
      if (!stillActive && !state.devices.some(isDevicePaused)) {
        window.clearInterval(state.pauseTickTimer);
        state.pauseTickTimer = null;
        refreshSelectedChildData(true);
      }
    }, 1000);
  } else if (!anyPaused && state.pauseTickTimer) {
    window.clearInterval(state.pauseTickTimer);
    state.pauseTickTimer = null;
  }
}

// ---------------------------------------------------------------------------
// Tab 1: Tổng quan (Overview)
// ---------------------------------------------------------------------------

function renderOverview(container) {
  const child = state.children.find((c) => c.child_id === state.selectedChildId);
  if (!child) {
    renderEmptyChildState(container);
    return;
  }
  const activeDevices = state.devices.filter((d) => d.status === "ACTIVE");
  const onlineDevices = activeDevices.filter(isDeviceOnline);
  const pausedDevices = activeDevices.filter(isDevicePaused);
  const pendingReqs = state.unlockRequests.filter((r) => r.status === "PENDING");
  const todaySec = (state.reports && state.reports.today_duration_sec) || 0;
  const weekdayMin = state.policy && state.policy.daily_quota_min ? state.policy.daily_quota_min.weekday : 90;
  const quotaSec = Math.max(60, weekdayMin * 60);
  const remainSec = Math.max(0, quotaSec - todaySec);
  const pct = Math.min(100, Math.round((todaySec / quotaSec) * 100));

  const headerActions = [];
  if (!isReadOnly()) {
    headerActions.push(
      el("button", {
        type: "button",
        className: "btn btn-primary btn-sm",
        text: "+ Thêm thiết bị",
        onClick: openEnrollModal,
      }),
      el("button", {
        type: "button",
        className: "btn btn-outline btn-sm",
        text: "Đổi tên bé",
        onClick: () => openRenameChildModal(child),
      }),
      el("button", {
        type: "button",
        className: "btn btn-danger-soft btn-sm",
        text: "Xóa hồ sơ",
        onClick: () => openDeleteChildModal(child),
      })
    );
  }

  container.appendChild(
    el("div", { className: "row-between" }, [
      el("div", {}, [
        el("strong", { text: child.name }),
        el("div", {
          className: "item-meta",
          text: state.policy ? `Chính sách phiên bản v${state.policy.policy_version} · Fail-open ${state.policy.offline_fail_open_days || 4} ngày` : "",
        }),
      ]),
      el("div", { className: "row-wrap" }, headerActions),
    ])
  );

  // Active Pause Mode Banner (F4 Bonus)
  if (pausedDevices.length > 0) {
    const pauseItems = pausedDevices.map((d) => {
      const rem = getPauseRemainingSec(d);
      return el("div", { className: "row-between" }, [
        el("span", {
          "data-pause-until": String(d.pause_until),
          "data-pause-prefix": `${getDeviceDisplayName(d)}: Đang tạm nghỉ · còn `,
          text: `${getDeviceDisplayName(d)}: Đang tạm nghỉ · còn ${formatCountdown(rem)}`,
        }),
        !isReadOnly()
          ? el("button", {
              type: "button",
              className: "btn btn-outline btn-sm",
              text: "Kết thúc tạm nghỉ",
              onClick: () => resumeDevicePause(d),
            })
          : null,
      ]);
    });
    container.appendChild(el("div", { className: "alert alert-warning stack-sm" }, pauseItems));
  }

  // 4 metric cards
  container.appendChild(
    el("div", { className: "grid-stats" }, [
      el("div", { className: "card" }, [
        el("div", { className: "stat-label", text: "Đã dùng hôm nay" }),
        el("div", { className: "stat-value", text: formatDuration(todaySec) }),
        el("div", { className: "progress-track" }, [
          el("div", { className: `progress-fill${pct >= 90 ? " danger" : ""}`, style: { width: `${pct}%` } }),
        ]),
      ]),
      el("div", { className: "card" }, [
        el("div", { className: "stat-label", text: "Còn lại ước tính" }),
        el("div", { className: "stat-value", text: formatDuration(remainSec) }),
        el("div", { className: "stat-sub", text: `Hạn mức ngày thường: ${weekdayMin}p` }),
      ]),
      el("div", { className: "card" }, [
        el("div", { className: "stat-label", text: "Thiết bị trực tuyến" }),
        el("div", { className: "stat-value", text: `${onlineDevices.length}/${activeDevices.length}` }),
        el("div", { className: "stat-sub", text: onlineDevices.length > 0 ? "Đang kết nối" : "Đang ngoại tuyến" }),
      ]),
      el("div", { className: "card" }, [
        el("div", { className: "stat-label", text: "Yêu cầu chờ duyệt" }),
        el("div", { className: "stat-value", text: String(pendingReqs.length) }),
        el("div", {
          className: "stat-sub",
          text: pendingReqs.length > 0 ? "Cần phụ huynh xem" : "Không có yêu cầu mới",
        }),
      ]),
    ])
  );

  // Quick emergency controls card + 2-Hour Pause Mode
  if (!isReadOnly()) {
    const devSelect = el(
      "select",
      { "aria-label": "Chọn thiết bị điều khiển" },
      activeDevices.length > 0
        ? activeDevices.map((d) => {
            const pTag = isDevicePaused(d) ? " · Đang tạm nghỉ" : "";
            return el("option", {
              value: d.device_id,
              text: `${getDeviceDisplayName(d)} (${isDeviceOnline(d) ? "Trực tuyến" : "Ngoại tuyến"}${pTag})`,
            });
          })
        : [el("option", { value: "", text: "Chưa có thiết bị đang hoạt động" })]
    );

    const getSelectedDevice = () => activeDevices.find((d) => d.device_id === devSelect.value) || null;

    const dispatchQuick = (cmdType, labelVi, danger, payload) => {
      const devId = devSelect.value;
      if (!devId) {
        showToast("Chưa có thiết bị", "Hãy ghép đôi thiết bị ở mục Thiết bị trước.", "warning");
        return;
      }
      openConfirmModal(
        `Xác nhận: ${labelVi}`,
        `Gửi lệnh ${labelVi} xuống thiết bị đã chọn? Lệnh sẽ thực thi ngay qua WebSocket (hoặc ngay khi thiết bị trực tuyến lại).`,
        labelVi,
        danger,
        async () => {
          await apiRequest(`/api/v1/web/devices/${encodeURIComponent(devId)}/command`, {
            method: "POST",
            body: { type: cmdType, payload: payload || {} },
          });
          showToast("Đã gửi lệnh", `Lệnh "${labelVi}" đã được phát tới thiết bị.`, "activity");
          await refreshSelectedChildData(true);
        }
      );
    };

    const pauseToggleBtn = el("button", {
      type: "button",
      className: "btn btn-outline",
      text: "Tạm nghỉ 2 giờ",
      onClick: () => {
        const dev = getSelectedDevice();
        if (!dev) {
          showToast("Chưa có thiết bị", "Hãy ghép đôi thiết bị trước khi bật tạm nghỉ.", "warning");
          return;
        }
        if (isDevicePaused(dev)) {
          resumeDevicePause(dev);
        } else {
          startDevicePause(dev, 120);
        }
      },
    });

    const syncPauseBtnText = () => {
      const dev = getSelectedDevice();
      if (dev && isDevicePaused(dev)) {
        pauseToggleBtn.textContent = "Kết thúc tạm nghỉ";
        pauseToggleBtn.className = "btn btn-warning-soft";
      } else {
        pauseToggleBtn.textContent = "Tạm nghỉ 2 giờ";
        pauseToggleBtn.className = "btn btn-outline";
      }
    };
    devSelect.addEventListener("change", syncPauseBtnText);
    syncPauseBtnText();

    container.appendChild(
      el("section", { className: "card stack-md" }, [
        el("h3", { className: "card-title", text: "Điều khiển khẩn cấp & Tạm nghỉ" }),
        el("div", { className: "field" }, [el("label", { text: "Thiết bị mục tiêu" }), devSelect]),
        el("div", { className: "row-wrap" }, [
          el("button", {
            type: "button",
            className: "btn btn-danger",
            text: "Khóa ngay",
            onClick: () => dispatchQuick("LOCK", "Khóa ngay", true, { reason: "parent_command" }),
          }),
          el("button", {
            type: "button",
            className: "btn btn-success",
            text: "Mở khóa",
            onClick: () => dispatchQuick("UNLOCK", "Mở khóa", false, {}),
          }),
          el("button", {
            type: "button",
            className: "btn btn-secondary",
            text: "+15 phút ngay",
            onClick: () => dispatchQuick("ADD_TIME", "Cộng thêm 15 phút", false, { minutes: 15 }),
          }),
          pauseToggleBtn,
          el("button", {
            type: "button",
            className: "btn btn-outline",
            text: "Đồng bộ chính sách",
            onClick: () => dispatchQuick("SYNC_POLICY", "Đồng bộ chính sách", false, {}),
          }),
        ]),
      ])
    );
  }

  // Reward Tasks Card (F1 Bonus)
  renderRewardTasksCard(container, child);

  // Pending unlock requests shortcut
  if (pendingReqs.length > 0) {
    container.appendChild(
      el("section", { className: "card stack-sm" }, [
        el("div", { className: "row-between" }, [
          el("h3", { className: "card-title", style: { margin: "0" }, text: `Yêu cầu thêm giờ đang chờ (${pendingReqs.length})` }),
          el("button", {
            type: "button",
            className: "btn btn-primary btn-sm",
            text: "Xem & duyệt",
            onClick: () => switchTab("requests"),
          }),
        ]),
        el("div", {
          className: "reason-box",
          text: pendingReqs[0].reason || `Xin thêm ${pendingReqs[0].requested_minutes} phút`,
        }),
      ])
    );
  }
}

function startDevicePause(dev, durationMin) {
  const mins = Number(durationMin) || 120;
  const devName = getDeviceDisplayName(dev);
  openConfirmModal(
    `Bật tạm nghỉ ${mins} phút`,
    `Tạm dừng toàn bộ khóa máy, đếm giờ, chặn ứng dụng và chặn web trên "${devName}" trong ${mins} phút (tự bật lại khi hết giờ)?`,
    `Tạm nghỉ ${mins} phút`,
    false,
    async () => {
      await apiRequest(`/api/v1/web/devices/${encodeURIComponent(dev.device_id)}/pause`, {
        method: "POST",
        body: { duration_min: mins },
      });
      showToast("Đã bật tạm nghỉ", `${devName} tạm ngưng kiểm soát trong ${mins} phút.`, "activity");
      await refreshSelectedChildData(true);
    }
  );
}

function resumeDevicePause(dev) {
  const devName = getDeviceDisplayName(dev);
  openConfirmModal(
    "Kết thúc tạm nghỉ",
    `Bật lại ngay toàn bộ quy tắc kiểm soát trên "${devName}"?`,
    "Kết thúc tạm nghỉ",
    false,
    async () => {
      await apiRequest(`/api/v1/web/devices/${encodeURIComponent(dev.device_id)}/resume`, {
        method: "POST",
      });
      showToast("Đã kết thúc tạm nghỉ", `${devName} đã bật lại kiểm soát.`, "activity");
      await refreshSelectedChildData(true);
    }
  );
}

function renderRewardTasksCard(container, child) {
  const ro = isReadOnly();
  const cardChildren = [
    el("div", { className: "row-between" }, [
      el("h3", { className: "card-title", style: { margin: "0" }, text: `Nhiệm vụ thưởng giờ (${state.rewardTasks.length})` }),
      el("span", { className: "item-meta", text: "Hoàn thành sẽ tự cộng phút xuống máy bé" }),
    ]),
  ];

  if (!ro) {
    const titleInp = el("input", {
      type: "text",
      placeholder: "Ví dụ: Làm xong bài tập Toán, Dọn góc học tập…",
      maxlength: "120",
    });
    const minInp = el("input", {
      type: "number",
      min: "1",
      max: "180",
      value: "15",
      style: { maxWidth: "110px" },
      "aria-label": "Số phút thưởng",
    });
    const addBtn = el("button", {
      type: "button",
      className: "btn btn-primary",
      text: "+ Tạo nhiệm vụ",
      onClick: async () => {
        const title = titleInp.value.trim();
        const rewardMin = Math.max(1, Math.min(180, parseInt(minInp.value || "15", 10) || 15));
        if (!title) {
          showToast("Thiếu tên nhiệm vụ", "Vui lòng nhập tên việc bé cần làm.", "warning");
          return;
        }
        addBtn.disabled = true;
        try {
          await apiRequest(`/api/v1/web/children/${child.child_id}/tasks`, {
            method: "POST",
            body: { title, reward_min: rewardMin },
          });
          titleInp.value = "";
          showToast("Đã tạo nhiệm vụ", `Đã thêm "${title}" (+${rewardMin} phút).`, "activity");
          await refreshSelectedChildData(true);
        } catch (err) {
          addBtn.disabled = false;
          showToast("Không tạo được nhiệm vụ", err.message, "security");
        }
      },
    });
    cardChildren.push(
      el("div", { className: "reward-form-row" }, [titleInp, minInp, addBtn])
    );
  }

  if (state.rewardTasks.length === 0) {
    cardChildren.push(
      el("p", { className: "hint", text: "Chưa có nhiệm vụ thưởng giờ nào cho bé." })
    );
  } else {
    const taskList = el("div", { className: "stack-sm" });
    for (const task of state.rewardTasks) {
      const done = task.status === "COMPLETED";
      const rowActions = [];
      if (!ro && !done) {
        rowActions.push(
          el("button", {
            type: "button",
            className: "btn btn-success btn-sm",
            text: `Hoàn thành & Thưởng (+${task.reward_min}p)`,
            onClick: async () => {
              try {
                await apiRequest(`/api/v1/web/tasks/${task.task_id}/complete`, { method: "POST" });
                showToast("Đã thưởng giờ!", `Đã cộng +${task.reward_min} phút cho nhiệm vụ "${task.title}".`, "activity");
                await refreshSelectedChildData(true);
              } catch (err) {
                showToast("Không thể thưởng giờ", err.message, "security");
              }
            },
          })
        );
      }
      if (!ro) {
        rowActions.push(
          el("button", {
            type: "button",
            className: "btn btn-danger-soft btn-sm",
            text: "Xóa",
            onClick: () =>
              openConfirmModal(
                "Xóa nhiệm vụ",
                `Xóa nhiệm vụ "${task.title}" khỏi danh sách?`,
                "Xóa",
                true,
                async () => {
                  await apiRequest(`/api/v1/web/tasks/${task.task_id}`, { method: "DELETE" });
                  showToast("Đã xóa nhiệm vụ", `Đã xóa "${task.title}".`, "activity");
                  await refreshSelectedChildData(true);
                }
              ),
          })
        );
      }
      taskList.appendChild(
        el("div", { className: "list-item" }, [
          el("div", { className: "row-between" }, [
            el("span", { className: "item-title", text: task.title }),
            el("span", {
              className: `pill ${done ? "pill-success" : "pill-primary"}`,
              text: done ? `Đã thưởng +${task.reward_min}p` : `+${task.reward_min} phút`,
            }),
          ]),
          el("div", {
            className: "item-meta",
            text: done
              ? `Hoàn thành lúc ${formatTime(task.completed_at)}`
              : `Tạo lúc ${formatTime(task.created_at)} · Chờ hoàn thành`,
          }),
          rowActions.length > 0 ? el("div", { className: "row-wrap" }, rowActions) : null,
        ])
      );
    }
    cardChildren.push(taskList);
  }

  container.appendChild(el("section", { className: "card stack-md" }, cardChildren));
}

function openAddChildModal() {
  const nameInput = el("input", { type: "text", placeholder: "Ví dụ: Bé An, Bống, Bin…", required: true });
  const form = el("div", { className: "stack-md" }, [
    el("div", { className: "field" }, [el("label", { text: "Tên bé là gì?" }), nameInput]),
  ]);

  const submitBtn = el("button", {
    type: "button",
    className: "btn btn-primary",
    text: "Tạo hồ sơ",
    onClick: async () => {
      const name = nameInput.value.trim();
      if (!name) {
        showToast("Thiếu thông tin", "Vui lòng nhập tên bé.", "warning");
        return;
      }
      submitBtn.disabled = true;
      try {
        const created = await apiRequest("/api/v1/web/children", {
          method: "POST",
          body: { name },
        });
        state.selectedChildId = created.child_id;
        closeModal();
        showToast("Đã tạo hồ sơ", `Đã thêm hồ sơ ${created.name}.`, "activity");
        await loadChildrenAndData();
      } catch (err) {
        submitBtn.disabled = false;
        showToast("Lỗi tạo hồ sơ", err.message, "security");
      }
    },
  });

  openModal("Thêm hồ sơ trẻ", form, [
    el("button", { type: "button", className: "btn btn-outline", text: "Đóng", onClick: closeModal }),
    submitBtn,
  ]);
}

function openRenameChildModal(child) {
  const nameInput = el("input", { type: "text", value: child.name || "", placeholder: "Nhập tên mới cho bé", required: true });
  const saveBtn = el("button", {
    type: "button",
    className: "btn btn-primary",
    text: "Lưu tên mới",
    onClick: async () => {
      const name = nameInput.value.trim();
      if (!name) {
        showToast("Thiếu thông tin", "Tên bé không được để trống.", "warning");
        return;
      }
      saveBtn.disabled = true;
      try {
        await apiRequest(`/api/v1/web/children/${child.child_id}`, {
          method: "PATCH",
          body: { name },
        });
        closeModal();
        showToast("Đã đổi tên hồ sơ", `Đã cập nhật thành "${name}" và đồng bộ tới máy trẻ.`, "activity");
        await loadChildrenAndData();
      } catch (err) {
        saveBtn.disabled = false;
        showToast("Không thể đổi tên", err.message, "security");
      }
    },
  });
  openModal(
    "Đổi tên hồ sơ trẻ",
    el("div", { className: "field" }, [el("label", { text: "Tên hiển thị mới của bé" }), nameInput]),
    [el("button", { type: "button", className: "btn btn-outline", text: "Hủy", onClick: closeModal }), saveBtn]
  );
}

function openDeleteChildModal(child) {
  const activeCount = state.devices.filter((d) => d.child_id === child.child_id && d.status === "ACTIVE").length;
  const warningText =
    activeCount > 0
      ? `Cảnh báo: Hồ sơ "${child.name}" đang còn ${activeCount} thiết bị hoạt động. Xóa hồ sơ sẽ thu hồi các thiết bị này và xóa toàn bộ lịch sử/nhiệm vụ liên quan.`
      : `Bạn chắc chắn muốn xóa hồ sơ "${child.name}" cùng toàn bộ chính sách và dữ liệu liên quan?`;
  openConfirmModal("Xác nhận xóa hồ sơ trẻ", warningText, activeCount > 0 ? "Xóa & thu hồi thiết bị" : "Xóa hồ sơ", true, async () => {
    await apiRequest(`/api/v1/web/children/${child.child_id}?force=true`, { method: "DELETE" });
    showToast("Đã xóa hồ sơ", `Hồ sơ "${child.name}" đã được xóa sạch.`, "security");
    state.selectedChildId = null;
    await loadChildrenAndData();
  });
}

function openRenameDeviceModal(dev) {
  const currentDisp = getDeviceDisplayName(dev);
  const nameInput = el("input", {
    type: "text",
    value: currentDisp,
    placeholder: dev.hostname ? `Để trống sẽ dùng tên máy gốc (${dev.hostname})` : "Ví dụ: Laptop học tập",
  });
  const saveBtn = el("button", {
    type: "button",
    className: "btn btn-primary",
    text: "Lưu tên thiết bị",
    onClick: async () => {
      saveBtn.disabled = true;
      try {
        const res = await apiRequest(`/api/v1/web/devices/${encodeURIComponent(dev.device_id)}`, {
          method: "PATCH",
          body: { display_name: nameInput.value.trim() },
        });
        closeModal();
        showToast("Đã đổi tên thiết bị", `Tên thiết bị hiện là "${res.display_name}".`, "activity");
        await refreshSelectedChildData(true);
      } catch (err) {
        saveBtn.disabled = false;
        showToast("Không thể đổi tên thiết bị", err.message, "security");
      }
    },
  });
  openModal(
    "Đổi tên thiết bị",
    el("div", { className: "stack-sm" }, [
      el("div", { className: "field" }, [el("label", { text: "Tên gợi nhớ cho thiết bị" }), nameInput]),
      dev.hostname ? el("p", { className: "hint", text: `Tên máy tính gốc (hostname): ${dev.hostname}` }) : null,
    ]),
    [el("button", { type: "button", className: "btn btn-outline", text: "Hủy", onClick: closeModal }), saveBtn]
  );
}

// ---------------------------------------------------------------------------
// Tab 2: Thiết bị & Ghép đôi (Devices & Enrollment)
// ---------------------------------------------------------------------------

function renderDevices(container) {
  const child = state.children.find((c) => c.child_id === state.selectedChildId);
  if (!child) {
    renderEmptyChildState(container);
    return;
  }

  const topActions = [];
  if (!isReadOnly()) {
    topActions.push(
      el("button", {
        type: "button",
        className: "btn btn-primary",
        text: "+ Thêm thiết bị",
        onClick: openEnrollModal,
      })
    );
  }

  container.appendChild(
    el("div", { className: "row-between" }, [
      el("div", {}, [
        el("strong", { text: `Thiết bị của ${child.name} (${state.devices.length})` }),
        el("div", { className: "item-meta", text: "Ghép đôi qua mã 8 ký tự có hiệu lực 10 phút." }),
      ]),
      el("div", { className: "row-wrap" }, topActions),
    ])
  );

  if (state.devices.length === 0) {
    container.appendChild(
      el("div", { className: "card" }, [
        el("p", { className: "hint", text: `Chưa có thiết bị nào được ghép đôi với hồ sơ ${child.name}.` }),
      ])
    );
    return;
  }

  const list = el("div", { className: "stack-md" });
  for (const dev of state.devices) {
    const online = isDeviceOnline(dev);
    const revoked = dev.status === "REVOKED";
    const paused = isDevicePaused(dev);
    const dispName = getDeviceDisplayName(dev);
    const hostNote = dev.hostname && dev.hostname !== dispName ? ` · Máy gốc: ${dev.hostname}` : "";
    const statusPill = revoked
      ? el("span", { className: "pill pill-danger", text: "Đã thu hồi" })
      : paused
      ? el("span", {
          className: "pill pill-warning",
          "data-pause-until": String(dev.pause_until),
          "data-pause-prefix": "Tạm nghỉ · ",
          text: `Tạm nghỉ · ${formatCountdown(getPauseRemainingSec(dev))}`,
        })
      : online
      ? el("span", { className: "pill pill-success", text: "Trực tuyến" })
      : el("span", { className: "pill pill-muted", text: "Ngoại tuyến" });

    const actions = [];
    if (!isReadOnly() && !revoked) {
      actions.push(
        el("button", {
          type: "button",
          className: "btn btn-outline btn-sm",
          text: "Đổi tên",
          onClick: () => openRenameDeviceModal(dev),
        }),
        el("button", {
          type: "button",
          className: paused ? "btn btn-warning-soft btn-sm" : "btn btn-secondary btn-sm",
          text: paused ? "Kết thúc tạm nghỉ" : "Tạm nghỉ 2 giờ",
          onClick: () => (paused ? resumeDevicePause(dev) : startDevicePause(dev, 120)),
        }),
        el("button", {
          type: "button",
          className: "btn btn-danger-soft btn-sm",
          text: "Thu hồi thiết bị",
          onClick: () =>
            openConfirmModal(
              "Xác nhận thu hồi thiết bị",
              `Thu hồi thiết bị "${dispName}"? Thiết bị sẽ bị ngắt kết nối ngay lập tức và xóa chứng thực cục bộ.`,
              "Thu hồi ngay",
              true,
              async () => {
                await apiRequest(`/api/v1/web/devices/${encodeURIComponent(dev.device_id)}/revoke`, {
                  method: "POST",
                });
                showToast("Đã thu hồi thiết bị", `${dispName} đã chuyển sang REVOKED.`, "security");
                await refreshSelectedChildData(true);
              }
            ),
        })
      );
    }

    list.appendChild(
      el("article", { className: "card stack-sm" }, [
        el("div", { className: "row-between" }, [
          el("div", { className: "item-title", text: dispName }),
          statusPill,
        ]),
        el("div", {
          className: "item-meta",
          text: `HĐH: ${dev.os_version || "Windows"} · Agent v${dev.agent_version || "1.0"} · Trạng thái: ${dev.last_agent_status || dev.status}${hostNote}`,
        }),
        el("div", {
          className: "item-meta",
          text: `Heartbeat cuối: ${formatTime(dev.last_heartbeat_at)} · Đã dùng: ${formatDuration(dev.quota_used_sec)} · Tray UI: ${dev.tray_ui_alive ? "Bật" : "Tắt"} · Fail-open: ${dev.fail_open_active ? "Đang bật" : "Không"}`,
        }),
        actions.length > 0 ? el("div", { className: "row-wrap" }, actions) : null,
      ])
    );
  }
  container.appendChild(list);
}

function openEnrollModal() {
  const hasChildren = state.children.length > 0;
  const pickerWrap = el("div", { className: hasChildren ? "field" : "field hidden" });
  const pickerLabel = el("label", { text: "Chọn hồ sơ trẻ hoặc tạo mới" });
  const pickerOptions = state.children.map((c) =>
    el("option", {
      value: String(c.child_id),
      text: c.name,
      selected: c.child_id === state.selectedChildId,
    })
  );
  pickerOptions.push(el("option", { value: "__new__", text: "+ Tạo hồ sơ trẻ mới…", selected: !hasChildren }));
  const picker = el("select", {}, pickerOptions);
  pickerWrap.appendChild(pickerLabel);
  pickerWrap.appendChild(picker);

  const newChildNameInput = el("input", {
    type: "text",
    placeholder: "Ví dụ: Bé An, Bống, Bin…",
    maxlength: "100",
  });
  const newChildWrap = el(
    "div",
    { className: hasChildren ? "field hidden" : "field" },
    [el("label", { text: "Tên bé là gì?" }), newChildNameInput]
  );

  const deviceDisplayInput = el("input", {
    type: "text",
    placeholder: "Tùy chọn (VD: Laptop học tập, Máy bàn phòng khách)",
    maxlength: "100",
  });
  const deviceDisplayWrap = el("div", { className: "field" }, [
    el("label", { text: "Tên gợi nhớ cho thiết bị (tùy chọn)" }),
    deviceDisplayInput,
  ]);

  const syncNewChildVisibility = () => {
    const createNew = !hasChildren || picker.value === "__new__";
    if (createNew) newChildWrap.classList.remove("hidden");
    else newChildWrap.classList.add("hidden");
  };
  picker.addEventListener("change", syncNewChildVisibility);
  syncNewChildVisibility();

  const codeBox = el("div", { className: "pair-code hidden" });
  const countdownEl = el("div", { className: "item-meta", style: { textAlign: "center" } });
  const statusEl = el("div", { className: "alert alert-success hidden" });
  const copyBtn = el("button", {
    type: "button",
    className: "btn btn-secondary hidden",
    text: "Sao chép mã",
    onClick: async () => {
      try {
        await navigator.clipboard.writeText(codeBox.textContent);
        showToast("Đã sao chép", `Mã ${codeBox.textContent} đã được lưu vào bộ nhớ tạm.`, "activity");
      } catch {
        showToast("Sao chép thủ công", `Hãy chạm giữ mã ${codeBox.textContent} để sao chép.`, "activity");
      }
    },
  });

  const genBtn = el("button", {
    type: "button",
    className: "btn btn-primary",
    text: "Tạo mã ghép đôi",
    onClick: async () => {
      const creatingNew = !hasChildren || picker.value === "__new__";
      const reqBody = {};
      const dispName = deviceDisplayInput.value.trim();
      if (dispName) reqBody.device_display_name = dispName;

      if (creatingNew) {
        const cname = newChildNameInput.value.trim();
        if (!cname) {
          showToast("Thiếu tên bé", "Vui lòng nhập tên bé trước khi tạo mã ghép đôi.", "warning");
          newChildNameInput.focus();
          return;
        }
        reqBody.child_name = cname;
      } else {
        reqBody.child_id = Number(picker.value);
      }

      genBtn.disabled = true;
      try {
        let baseline = new Set();
        if (!creatingNew && reqBody.child_id) {
          const beforeRes = await apiRequest(`/api/v1/web/children/${reqBody.child_id}/devices`);
          baseline = new Set((beforeRes.devices || []).map((d) => d.device_id));
        }
        const res = await apiRequest("/api/v1/web/enroll-code", {
          method: "POST",
          body: reqBody,
        });
        const targetChildId = Number(res.child_id);
        if (res.created_child) {
          state.selectedChildId = targetChildId;
          await loadChildrenAndData();
        }

        picker.disabled = true;
        newChildNameInput.disabled = true;
        deviceDisplayInput.disabled = true;
        codeBox.textContent = res.code;
        codeBox.classList.remove("hidden");
        copyBtn.classList.remove("hidden");
        genBtn.classList.add("hidden");

        const expiresAt = Number(res.expires_at);
        const tickId = window.setInterval(() => {
          const left = Math.max(0, Math.ceil(expiresAt - Date.now() / 1000));
          if (left <= 0) {
            window.clearInterval(tickId);
            countdownEl.textContent = "Mã ghép đôi đã hết hạn. Bấm Tạo mã mới.";
            genBtn.textContent = "Tạo mã mới";
            genBtn.disabled = false;
            genBtn.classList.remove("hidden");
            picker.disabled = false;
            newChildNameInput.disabled = false;
            deviceDisplayInput.disabled = false;
          } else {
            const m = Math.floor(left / 60);
            const s = left % 60;
            countdownEl.textContent = `Mã cho ${res.child_name} hết hạn sau ${String(m).padStart(2, "0")}:${String(s).padStart(2, "0")} · Đang chờ máy trẻ nhập mã…`;
          }
        }, 500);
        state.pairTimers.push(tickId);

        const pollId = window.setInterval(async () => {
          try {
            const check = await apiRequest(`/api/v1/web/children/${targetChildId}/devices`);
            const devs = check.devices || [];
            if (devs.some((d) => !baseline.has(d.device_id))) {
              for (const tid of state.pairTimers) window.clearInterval(tid);
              state.pairTimers = [];
              pickerWrap.classList.add("hidden");
              newChildWrap.classList.add("hidden");
              deviceDisplayWrap.classList.add("hidden");
              codeBox.classList.add("hidden");
              copyBtn.classList.add("hidden");
              countdownEl.textContent = "";
              statusEl.textContent = `Ghép đôi thành công! Thiết bị mới đã kết nối an toàn với hồ sơ ${res.child_name}.`;
              statusEl.classList.remove("hidden");
              state.selectedChildId = targetChildId;
              await loadChildrenAndData();
            }
          } catch {
            // ignore transient poll error
          }
        }, 2000);
        state.pairTimers.push(pollId);
      } catch (err) {
        genBtn.disabled = false;
        showToast("Không tạo được mã", err.message, "security");
      }
    },
  });

  openModal(
    "Thêm thiết bị mới",
    el("div", { className: "stack-md" }, [pickerWrap, newChildWrap, deviceDisplayWrap, codeBox, countdownEl, statusEl]),
    [
      copyBtn,
      genBtn,
      el("button", { type: "button", className: "btn btn-outline", text: "Đóng", onClick: closeModal }),
    ]
  );
}

// ---------------------------------------------------------------------------
// Tab 3: Thời gian & Lịch 7x48 (Mobile-Optimized)
// ---------------------------------------------------------------------------

function ensurePolicyDraft() {
  if (!state.policyDraft && state.policy) {
    state.policyDraft = deepClone(state.policy);
  }
  const d = state.policyDraft;
  if (!d) return null;
  if (!d.daily_quota_min) d.daily_quota_min = { weekday: 90, weekend: 150 };
  if (!Array.isArray(d.weekly_schedule) || d.weekly_schedule.length !== 7) {
    d.weekly_schedule = Array.from({ length: 7 }, () => Array(48).fill(1));
  }
  if (!d.app_control) d.app_control = { mode: "BLOCKLIST", blocked_apps: [], allowed_apps: [], group_budgets: [] };
  if (!Array.isArray(d.app_control.group_budgets)) d.app_control.group_budgets = [];
  if (!d.dns_control) {
    d.dns_control = { enforce_safesearch: true, blocked_categories: [], blocked_domains: [], allowed_domains: [] };
  }
  return d;
}

async function savePolicyDraft(partialKeys) {
  const draft = ensurePolicyDraft();
  if (!draft || !state.selectedChildId) return;
  const body = { expected_version: state.policy ? state.policy.policy_version : undefined };
  for (const k of partialKeys) {
    body[k] = draft[k];
  }
  try {
    const res = await apiRequest(`/api/v1/web/children/${state.selectedChildId}/policy`, {
      method: "PUT",
      body,
    });
    const newVer = res.policy_version || (state.policy ? state.policy.policy_version + 1 : 1);
    state.policySavedNotice = `Đã lưu · Phiên bản ${newVer}`;
    showToast("Đã lưu chính sách", `Phiên bản ${newVer} đã được đẩy tới thiết bị trẻ.`, "activity");
    await refreshSelectedChildData(true);
  } catch (err) {
    if (err.status === 409) {
      openConfirmModal(
        "Xung đột phiên bản chính sách (409)",
        "Chính sách đã được cập nhật từ một thiết bị khác. Tải lại phiên bản mới nhất để tránh ghi đè?",
        "Tải lại bản mới",
        false,
        async () => {
          state.policyDraft = null;
          await refreshSelectedChildData(false);
        }
      );
      return;
    }
    showToast("Lỗi lưu chính sách", err.message, "security");
  }
}

function renderSchedule(container) {
  if (!state.selectedChildId) {
    renderEmptyChildState(container);
    return;
  }
  const draft = ensurePolicyDraft();
  if (!draft) {
    container.appendChild(el("div", { className: "card" }, [el("p", { className: "hint", text: "Chưa có chính sách cho hồ sơ này." })]));
    return;
  }
  const ro = isReadOnly();

  if (state.policySavedNotice) {
    container.appendChild(el("div", { className: "alert alert-success", text: state.policySavedNotice }));
  }

  // 1. Daily quota card
  const weekdayInp = el("input", {
    type: "number",
    min: "0",
    max: "1440",
    value: String(draft.daily_quota_min.weekday ?? 90),
    disabled: ro,
    onInput: (e) => {
      draft.daily_quota_min.weekday = Math.max(0, Math.min(1440, parseInt(e.target.value || "0", 10) || 0));
    },
  });
  const weekendInp = el("input", {
    type: "number",
    min: "0",
    max: "1440",
    value: String(draft.daily_quota_min.weekend ?? 150),
    disabled: ro,
    onInput: (e) => {
      draft.daily_quota_min.weekend = Math.max(0, Math.min(1440, parseInt(e.target.value || "0", 10) || 0));
    },
  });

  container.appendChild(
    el("section", { className: "card stack-md" }, [
      el("h3", { className: "card-title", text: "Hạn mức thời gian hằng ngày (phút)" }),
      el("div", { className: "grid-2" }, [
        el("div", { className: "field" }, [el("label", { text: "Ngày thường (Thứ 2 – Thứ 6)" }), weekdayInp]),
        el("div", { className: "field" }, [el("label", { text: "Cuối tuần (Thứ 7 – Chủ nhật)" }), weekendInp]),
      ]),
    ])
  );

  // 2. Group budgets card (study=null unlimited vs games finite)
  const budgetList = el("div", { className: "stack-sm" });
  const renderBudgets = () => {
    clearNode(budgetList);
    if (draft.app_control.group_budgets.length === 0) {
      budgetList.appendChild(el("p", { className: "hint", text: "Chưa có ngân sách theo nhóm ứng dụng." }));
      return;
    }
    draft.app_control.group_budgets.forEach((grp, idx) => {
      const gid = grp.group_id || grp.group || `nhom_${idx + 1}`;
      const unlimited = grp.daily_limit_min === null || grp.daily_limit_min === undefined;
      const appsStr = Array.isArray(grp.apps) ? grp.apps.join(", ") : "";

      const minInput = el("input", {
        type: "number",
        min: "0",
        max: "1440",
        value: unlimited ? "45" : String(grp.daily_limit_min),
        disabled: ro || unlimited,
        onInput: (e) => {
          grp.daily_limit_min = Math.max(0, Math.min(1440, parseInt(e.target.value || "0", 10) || 0));
        },
      });
      const unlimCheck = el("input", {
        type: "checkbox",
        checked: unlimited,
        disabled: ro,
        onChange: (e) => {
          grp.daily_limit_min = e.target.checked ? null : Math.max(0, parseInt(minInput.value || "45", 10) || 45);
          renderBudgets();
        },
      });
      const appsInput = el("input", {
        type: "text",
        value: appsStr,
        placeholder: "solitaire.exe, roblox.exe",
        disabled: ro,
        onInput: (e) => {
          grp.apps = e.target.value
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
        },
      });

      budgetList.appendChild(
        el("div", { className: "list-item" }, [
          el("div", { className: "row-between" }, [
            el("span", { className: "item-title", text: `Nhóm: ${gid}` }),
            !ro
              ? el("button", {
                  type: "button",
                  className: "btn btn-danger-soft btn-sm",
                  text: "Xóa nhóm",
                  onClick: () => {
                    draft.app_control.group_budgets.splice(idx, 1);
                    renderBudgets();
                  },
                })
              : null,
          ]),
          el("label", { className: "check-row" }, [unlimCheck, el("span", { text: "Không giới hạn thời gian (null)" })]),
          !unlimited ? el("div", { className: "field" }, [el("label", { text: "Giới hạn (phút/ngày)" }), minInput]) : null,
          el("div", { className: "field" }, [el("label", { text: "Ứng dụng trong nhóm (cách nhau dấu phẩy)" }), appsInput]),
        ])
      );
    });
  };
  renderBudgets();

  const addGroupBtn = !ro
    ? el("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        text: "+ Thêm nhóm ngân sách",
        onClick: () => {
          const nameInp = el("input", { type: "text", placeholder: "Ví dụ: study hoặc games" });
          const limInp = el("input", { type: "number", min: "0", max: "1440", value: "45" });
          const unlimCb = el("input", { type: "checkbox" });
          const ok = el("button", {
            type: "button",
            className: "btn btn-primary",
            text: "Thêm nhóm",
            onClick: () => {
              const gid = nameInp.value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
              if (!gid) return;
              draft.app_control.group_budgets.push({
                group_id: gid,
                apps: [],
                daily_limit_min: unlimCb.checked ? null : Math.max(0, parseInt(limInp.value || "45", 10) || 45),
                kill_on_lock: gid === "games",
              });
              closeModal();
              renderBudgets();
            },
          });
          openModal(
            "Thêm nhóm ngân sách",
            el("div", { className: "stack-md" }, [
              el("div", { className: "field" }, [el("label", { text: "Mã nhóm (chữ thường, không dấu)" }), nameInp]),
              el("label", { className: "check-row" }, [unlimCb, el("span", { text: "Không giới hạn (học tập)" })]),
              el("div", { className: "field" }, [el("label", { text: "Hạn mức phút/ngày (nếu giới hạn)" }), limInp]),
            ]),
            [el("button", { type: "button", className: "btn btn-outline", text: "Hủy", onClick: closeModal }), ok]
          );
        },
      })
    : null;

  container.appendChild(
    el("section", { className: "card stack-md" }, [
      el("div", { className: "row-between" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Ngân sách theo nhóm ứng dụng" }),
        addGroupBtn,
      ]),
      budgetList,
    ])
  );

  // 3. Mobile touch-friendly 7x48 Weekly Schedule
  const dayTabs = el("div", { className: "day-tabs" });
  const slotGrid = el("div", { className: "slot-grid" });
  const daySummary = el("div", { className: "item-meta" });

  const renderDaySlots = () => {
    clearNode(dayTabs);
    DAYS_SHORT.forEach((lbl, idx) => {
      dayTabs.appendChild(
        el("button", {
          type: "button",
          className: `day-tab${state.selectedDay === idx ? " active" : ""}`,
          text: lbl,
          onClick: () => {
            state.selectedDay = idx;
            renderDaySlots();
          },
        })
      );
    });

    const row = draft.weekly_schedule[state.selectedDay];
    const allowedCount = row.filter((v) => v === 1).length;
    daySummary.textContent = `${DAYS_VI[state.selectedDay]} · Cho phép ${allowedCount}/48 khung giờ (${(allowedCount * 0.5).toFixed(1)} giờ). Chạm vào từng ô để bật/tắt.`;

    clearNode(slotGrid);
    row.forEach((val, slotIdx) => {
      slotGrid.appendChild(
        el("button", {
          type: "button",
          className: `slot-btn${val === 1 ? " allowed" : ""}`,
          disabled: ro,
          text: slotLabel(slotIdx),
          onClick: () => {
            row[slotIdx] = row[slotIdx] === 1 ? 0 : 1;
            renderDaySlots();
          },
        })
      );
    });
  };
  renderDaySlots();

  const applyPreset = (fn) => {
    fn(draft.weekly_schedule[state.selectedDay]);
    renderDaySlots();
  };

  const presets = !ro
    ? el("div", { className: "row-wrap" }, [
        el("button", {
          type: "button",
          className: "btn btn-outline btn-sm",
          text: "Mẫu 07:00–21:00",
          onClick: () => applyPreset((r) => { for (let i = 0; i < 48; i++) r[i] = i >= 14 && i < 42 ? 1 : 0; }),
        }),
        el("button", {
          type: "button",
          className: "btn btn-outline btn-sm",
          text: "Cuối tuần 07:00–22:00",
          onClick: () => applyPreset((r) => { for (let i = 0; i < 48; i++) r[i] = i >= 14 && i < 44 ? 1 : 0; }),
        }),
        el("button", {
          type: "button",
          className: "btn btn-outline btn-sm",
          text: "Bật cả ngày",
          onClick: () => applyPreset((r) => r.fill(1)),
        }),
        el("button", {
          type: "button",
          className: "btn btn-outline btn-sm",
          text: "Khóa cả ngày",
          onClick: () => applyPreset((r) => r.fill(0)),
        }),
        el("button", {
          type: "button",
          className: "btn btn-secondary btn-sm",
          text: "Chép sang T2–T6",
          onClick: () => {
            const src = draft.weekly_schedule[state.selectedDay].slice();
            for (let d = 0; d < 5; d++) draft.weekly_schedule[d] = src.slice();
            showToast("Đã sao chép lịch", "Đã áp dụng khung giờ này cho Thứ 2 đến Thứ 6.", "activity");
          },
        }),
      ])
    : null;

  container.appendChild(
    el("section", { className: "card stack-md" }, [
      el("h3", { className: "card-title", text: "Lịch sử dụng theo tuần (7×48 · mỗi ô 30 phút)" }),
      dayTabs,
      daySummary,
      presets,
      slotGrid,
    ])
  );

  if (!ro) {
    container.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-primary btn-block",
        text: "Lưu hạn mức & lịch sử dụng",
        onClick: () => savePolicyDraft(["daily_quota_min", "weekly_schedule", "app_control"]),
      })
    );
  }
}

// ---------------------------------------------------------------------------
// Tab 4: Ứng dụng & Website (BLOCKLIST/ALLOWLIST + DNS 6 categories)
// ---------------------------------------------------------------------------

function formatAppEntries(list) {
  if (!Array.isArray(list)) return "";
  return list
    .map((item) => {
      if (typeof item === "string") return item;
      if (item && typeof item === "object") {
        const nm = item.name || item.exe_name || "";
        const sha = item.sha256 ? ` | ${item.sha256}` : "";
        return `${nm}${sha}`.trim();
      }
      return "";
    })
    .filter(Boolean)
    .join("\n");
}

function parseAppEntries(rawText) {
  return rawText
    .split("\n")
    .map((line) => line.trim())
    .filter(Boolean)
    .map((line) => {
      const parts = line.split("|").map((s) => s.trim());
      if (parts.length >= 2 && parts[1]) {
        return { name: parts[0], sha256: parts[1].toLowerCase() };
      }
      return parts[0];
    });
}

function renderFilters(container) {
  if (!state.selectedChildId) {
    renderEmptyChildState(container);
    return;
  }
  const draft = ensurePolicyDraft();
  if (!draft) {
    container.appendChild(el("div", { className: "card" }, [el("p", { className: "hint", text: "Chưa có chính sách lọc." })]));
    return;
  }
  const ro = isReadOnly();
  const ac = draft.app_control;
  const dc = draft.dns_control;
  if (!Array.isArray(dc.blocked_categories)) dc.blocked_categories = [];
  if (!Array.isArray(dc.blocked_domains)) dc.blocked_domains = [];
  if (!Array.isArray(dc.allowed_domains)) dc.allowed_domains = [];

  if (state.policySavedNotice) {
    container.appendChild(el("div", { className: "alert alert-success", text: state.policySavedNotice }));
  }

  // App Control Card
  const modeSelect = el(
    "select",
    {
      disabled: ro,
      onChange: (e) => {
        ac.mode = e.target.value;
      },
    },
    [
      el("option", { value: "BLOCKLIST", text: "BLOCKLIST — Chặn các ứng dụng trong danh sách", selected: (ac.mode || "BLOCKLIST") === "BLOCKLIST" }),
      el("option", { value: "ALLOWLIST", text: "ALLOWLIST — Chỉ cho phép các ứng dụng được duyệt", selected: ac.mode === "ALLOWLIST" }),
    ]
  );

  const blockedAppsArea = el("textarea", {
    rows: "4",
    disabled: ro,
    placeholder: "Mỗi dòng 1 tên ứng dụng (hoặc ten.exe | ma_sha256)",
    value: formatAppEntries(ac.blocked_apps),
    onInput: (e) => {
      ac.blocked_apps = parseAppEntries(e.target.value);
    },
  });

  const allowedAppsArea = el("textarea", {
    rows: "3",
    disabled: ro,
    placeholder: "Danh sách ứng dụng được phép khi bật chế độ ALLOWLIST",
    value: formatAppEntries(ac.allowed_apps),
    onInput: (e) => {
      ac.allowed_apps = parseAppEntries(e.target.value);
    },
  });

  container.appendChild(
    el("section", { className: "card stack-md" }, [
      el("h3", { className: "card-title", text: "Kiểm soát ứng dụng (F2)" }),
      el("div", { className: "field" }, [el("label", { text: "Chế độ lọc ứng dụng" }), modeSelect]),
      el("div", { className: "field" }, [el("label", { text: "Danh sách ứng dụng bị chặn (BLOCKLIST)" }), blockedAppsArea]),
      el("div", { className: "field" }, [el("label", { text: "Danh sách ứng dụng cho phép (ALLOWLIST)" }), allowedAppsArea]),
    ])
  );

  // Website / DNS Control Card
  const safeSearchCb = el("input", {
    type: "checkbox",
    checked: dc.enforce_safesearch !== false,
    disabled: ro,
    onChange: (e) => {
      dc.enforce_safesearch = e.target.checked;
    },
  });

  const catGrid = el(
    "div",
    { className: "grid-2" },
    DNS_CATEGORIES.map((cat) => {
      const checked = dc.blocked_categories.includes(cat.key);
      const cb = el("input", {
        type: "checkbox",
        checked,
        disabled: ro,
        onChange: (e) => {
          const set = new Set(dc.blocked_categories);
          if (e.target.checked) set.add(cat.key);
          else set.delete(cat.key);
          dc.blocked_categories = Array.from(set);
        },
      });
      return el("label", { className: "check-row" }, [cb, el("span", { text: `Chặn nhóm: ${cat.label}` })]);
    })
  );

  const blockedDomArea = el("textarea", {
    rows: "3",
    disabled: ro,
    placeholder: "tiktok.com, facebook.com (mỗi dòng 1 tên miền)",
    value: dc.blocked_domains.join("\n"),
    onInput: (e) => {
      dc.blocked_domains = e.target.value
        .split(/[\n,]/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
    },
  });

  const allowedDomArea = el("textarea", {
    rows: "3",
    disabled: ro,
    placeholder: "khanacademy.org, hcmus.edu.vn (ưu tiên luôn cho phép)",
    value: dc.allowed_domains.join("\n"),
    onInput: (e) => {
      dc.allowed_domains = e.target.value
        .split(/[\n,]/)
        .map((s) => s.trim().toLowerCase())
        .filter(Boolean);
    },
  });

  container.appendChild(
    el("section", { className: "card stack-md" }, [
      el("h3", { className: "card-title", text: "Lọc website & DNS an toàn (6 nhóm danh mục)" }),
      el("label", { className: "check-row" }, [
        safeSearchCb,
        el("span", { text: "Cưỡng chế SafeSearch (Google, Bing, YouTube Restricted)" }),
      ]),
      el("div", { className: "field" }, [el("label", { text: "Danh mục tên miền cần chặn" }), catGrid]),
      el("div", { className: "grid-2" }, [
        el("div", { className: "field" }, [el("label", { text: "Tên miền chặn bổ sung" }), blockedDomArea]),
        el("div", { className: "field" }, [el("label", { text: "Tên miền luôn cho phép (ngoại lệ)" }), allowedDomArea]),
      ]),
    ])
  );

  if (!ro) {
    container.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-primary btn-block",
        text: "Lưu quy tắc ứng dụng & website",
        onClick: () => savePolicyDraft(["app_control", "dns_control"]),
      })
    );
  }
}

// ---------------------------------------------------------------------------
// Tab 5: Yêu cầu thêm giờ (Unlock Requests + Vietnamese Reason)
// ---------------------------------------------------------------------------

function renderRequests(container) {
  if (!state.selectedChildId) {
    renderEmptyChildState(container);
    return;
  }
  const ro = isReadOnly();
  const child = state.children.find((c) => c.child_id === state.selectedChildId);
  container.appendChild(
    el("div", { className: "row-between" }, [
      el("strong", { text: `Yêu cầu xin thêm giờ${child ? ` — ${child.name}` : ""} (${state.unlockRequests.length})` }),
      el("span", { className: "item-meta", text: "Cập nhật tức thì qua WebSocket" }),
    ])
  );

  if (state.unlockRequests.length === 0) {
    container.appendChild(
      el("div", { className: "card" }, [
        el("p", { className: "hint", text: "Chưa có yêu cầu xin thêm thời gian nào từ trẻ." }),
      ])
    );
    return;
  }

  const list = el("div", { className: "stack-md" });
  for (const req of state.unlockRequests) {
    const isPending = req.status === "PENDING";
    const statusPill =
      req.status === "APPROVED"
        ? el("span", { className: "pill pill-success", text: `Đã đồng ý (+${req.granted_minutes || req.requested_minutes}p)` })
        : req.status === "REJECTED"
        ? el("span", { className: "pill pill-danger", text: "Đã từ chối" })
        : el("span", { className: "pill pill-warning", text: "Đang chờ duyệt" });

    const reasonText = (req.reason || "").trim() || "(Trẻ không ghi thêm lý do cụ thể)";
    const devLabel = req.device_name || req.display_name || req.device_id;
    const actionRow = [];

    if (!ro && isPending) {
      const decide = async (approve) => {
        try {
          const reqMins = Number(req.requested_minutes) || 15;
          await apiRequest(`/api/v1/web/unlock-requests/${req.request_id}/decision`, {
            method: "POST",
            body: { approve, minutes: reqMins },
          });
          showToast(
            approve ? "Đã phê duyệt thêm giờ" : "Đã từ chối yêu cầu",
            approve ? `Đã gửi lệnh cộng +${reqMins} phút xuống máy trẻ.` : "Đã phản hồi từ chối tới máy trẻ.",
            "activity"
          );
          await refreshSelectedChildData(true);
        } catch (err) {
          showToast("Không thể xử lý yêu cầu", err.message, "security");
        }
      };

      actionRow.push(
        el("button", {
          type: "button",
          className: "btn btn-success",
          style: { flex: "1" },
          text: `Đồng ý (+${req.requested_minutes || 15}p)`,
          onClick: () => decide(true),
        }),
        el("button", {
          type: "button",
          className: "btn btn-danger-soft",
          style: { flex: "1" },
          text: "Từ chối",
          onClick: () => decide(false),
        })
      );
    }

    list.appendChild(
      el("article", { className: "card stack-sm" }, [
        el("div", { className: "row-between" }, [
          el("span", { className: "item-title", text: `Xin thêm ${req.requested_minutes || 15} phút` }),
          statusPill,
        ]),
        el("div", { className: "item-meta", text: `Thời điểm: ${formatTime(req.ts)} · Thiết bị: ${devLabel}` }),
        el("div", { className: "reason-box", text: `Lý do của trẻ: ${reasonText}` }),
        actionRow.length > 0 ? el("div", { className: "row-wrap" }, actionRow) : null,
      ])
    );
  }
  container.appendChild(list);
}

// ---------------------------------------------------------------------------
// Tab 6: Báo cáo, Xuất CSV/PDF, Nhật ký kiểm toán & Xóa dữ liệu F3
// ---------------------------------------------------------------------------

function renderReports(container) {
  if (!state.selectedChildId) {
    renderEmptyChildState(container);
    return;
  }
  const rep = state.reports;
  const cid = state.selectedChildId;
  const ro = isReadOnly();
  const child = state.children.find((c) => c.child_id === cid);

  const exportBar = el("div", { className: "row-wrap no-print" }, [
    el("a", {
      className: "btn btn-secondary btn-sm",
      href: cid ? `/api/v1/web/children/${cid}/reports/export?days=7` : "#",
      download: `familio_report_child_${cid || 0}_7d.csv`,
      text: "Xuất CSV (7 ngày)",
    }),
    el("button", {
      type: "button",
      className: "btn btn-outline btn-sm",
      text: "Xuất / In PDF",
      onClick: () => window.print(),
    }),
  ]);

  container.appendChild(
    el("div", { className: "row-between" }, [
      el("strong", { text: `Báo cáo hoạt động 7 ngày${child ? ` — ${child.name}` : ""}` }),
      exportBar,
    ])
  );

  if (rep) {
    const blocked = rep.blocked_summary || { blocked_app: 0, blocked_domain: 0, total_blocked: 0 };
    container.appendChild(
      el("div", { className: "grid-stats" }, [
        el("div", { className: "card" }, [
          el("div", { className: "stat-label", text: "24 giờ qua" }),
          el("div", { className: "stat-value", text: formatDuration(rep.today_duration_sec) }),
        ]),
        el("div", { className: "card" }, [
          el("div", { className: "stat-label", text: "Tổng 7 ngày" }),
          el("div", { className: "stat-value", text: formatDuration(rep.period_duration_sec) }),
        ]),
        el("div", { className: "card" }, [
          el("div", { className: "stat-label", text: "Ứng dụng bị chặn" }),
          el("div", { className: "stat-value", text: String(blocked.blocked_app) }),
        ]),
        el("div", { className: "card" }, [
          el("div", { className: "stat-label", text: "Website bị chặn" }),
          el("div", { className: "stat-value", text: String(blocked.blocked_domain) }),
        ]),
      ])
    );

    // Inline CSS bar chart
    const daily = rep.daily_usage || [];
    const maxSec = Math.max(60, ...daily.map((d) => Number(d.total_duration_sec) || 0));
    const chartEl =
      daily.length > 0
        ? el(
            "div",
            { className: "bar-chart" },
            daily.map((d) => {
              const sec = Number(d.total_duration_sec) || 0;
              const hPct = Math.max(4, Math.round((sec / maxSec) * 100));
              const shortDay = String(d.day || "").slice(5);
              return el("div", { className: "bar-col" }, [
                el("span", { className: "bar-val", text: `${Math.round(sec / 60)}p` }),
                el("div", { className: "bar-fill", style: { height: `${hPct}%` } }),
                el("span", { className: "bar-lbl", text: shortDay }),
              ]);
            })
          )
        : el("p", { className: "hint", text: "Chưa có dữ liệu sử dụng trong 7 ngày gần nhất." });

    container.appendChild(
      el("section", { className: "card" }, [
        el("h3", { className: "card-title", text: "Biểu đồ thời lượng theo ngày" }),
        chartEl,
      ])
    );

    // Top 10 Apps & Top 10 Domains
    const topApps = rep.top_apps || [];
    const topDomains = rep.top_domains || [];

    const appCard = el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", text: "Top 10 ứng dụng" }),
      ...(topApps.length > 0
        ? topApps.map((a, i) =>
            el("div", { className: "row-between" }, [
              el("span", { text: `${i + 1}. ${a.subject}` }),
              el("span", { className: "pill pill-primary", text: formatDuration(a.total_duration_sec) }),
            ])
          )
        : [el("p", { className: "hint", text: "Chưa có dữ liệu ứng dụng." })]),
    ]);

    const domainCard = el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", text: "Top 10 tên miền (SLD)" }),
      ...(topDomains.length > 0
        ? topDomains.map((d, i) =>
            el("div", { className: "row-between" }, [
              el("span", { text: `${i + 1}. ${d.subject}` }),
              el("span", { className: "pill pill-muted", text: `${d.count} lượt` }),
            ])
          )
        : [el("p", { className: "hint", text: "Chưa có dữ liệu tên miền." })]),
    ]);

    container.appendChild(el("div", { className: "grid-2" }, [appCard, domainCard]));
  }

  // Audit Logs Card
  const auditNodes =
    state.auditLogs.length > 0
      ? state.auditLogs.slice(0, 25).map((log) =>
          el("div", { className: "list-item" }, [
            el("div", { className: "row-between" }, [
              el("span", { className: "item-title", text: log.action }),
              el("span", { className: "pill pill-muted", text: log.actor_role || "parent" }),
            ]),
            el("div", {
              className: "item-meta",
              text: `${formatTime(log.created_at)} · IP: ${log.ip_address || "—"}`,
            }),
            log.new_value_json
              ? el("div", { className: "item-meta", text: `Giá trị mới: ${String(log.new_value_json).slice(0, 180)}` })
              : null,
          ])
        )
      : [el("p", { className: "hint", text: "Chưa có bản ghi kiểm toán nào." })];

  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", text: "Nhật ký kiểm toán (Minh bạch F4)" }),
      ...auditNodes,
    ])
  );

  // Two-step Wipe Child Data (F3)
  if (!ro && cid) {
    container.appendChild(
      el("section", { className: "card stack-sm no-print" }, [
        el("h3", { className: "card-title", text: "Quyền riêng tư dữ liệu (F3)" }),
        el("p", {
          className: "hint",
          text: "Dữ liệu hoạt động tự động xóa sau 90 ngày. Bạn có thể xóa ngay toàn bộ sự kiện trên Server và bộ đệm máy trẻ (vẫn giữ nguyên ghép đôi thiết bị).",
        }),
        el("button", {
          type: "button",
          className: "btn btn-danger",
          text: "Xóa toàn bộ dữ liệu của con tôi",
          onClick: () => openTwoStepWipeModal(cid),
        }),
      ])
    );
  }
}

function openTwoStepWipeModal(childId) {
  const confirmInput = el("input", { type: "text", placeholder: "Nhập chữ XOA để xác nhận" });
  const delBtn = el("button", {
    type: "button",
    className: "btn btn-danger",
    disabled: true,
    text: "Xóa vĩnh viễn dữ liệu",
    onClick: async () => {
      delBtn.disabled = true;
      try {
        await apiRequest(`/api/v1/web/children/${childId}/data`, { method: "DELETE" });
        closeModal();
        showToast("Đã xóa dữ liệu F3", "Đã xóa sự kiện trên Server và gửi lệnh WIPE_LOCAL_DATA tới máy trẻ.", "security");
        await refreshSelectedChildData(true);
      } catch (err) {
        delBtn.disabled = false;
        showToast("Không thể xóa dữ liệu", err.message, "security");
      }
    },
  });
  confirmInput.addEventListener("input", () => {
    delBtn.disabled = confirmInput.value.trim().toUpperCase() !== "XOA";
  });

  openModal(
    "Xác nhận 2 bước — Xóa toàn bộ dữ liệu",
    el("div", { className: "stack-md" }, [
      el("p", {
        style: { margin: "0" },
        text: "Hành động này sẽ xóa toàn bộ lịch sử hoạt động của trẻ trên máy chủ và bộ đệm cục bộ trên máy trẻ (không làm mất kết nối ghép đôi DPAPI).",
      }),
      el("div", { className: "field" }, [el("label", { text: "Nhập XOA vào ô bên dưới để xác nhận" }), confirmInput]),
    ]),
    [el("button", { type: "button", className: "btn btn-outline", text: "Hủy", onClick: closeModal }), delBtn]
  );
}

// ---------------------------------------------------------------------------
// Tab 7: Bảo mật, Thông báo & Tài khoản (Security & Notifications)
// ---------------------------------------------------------------------------

function renderSecurity(container) {
  const unreadCount = state.notifications.filter((n) => !n.read).length;
  const failOpenDays = (state.policy && state.policy.offline_fail_open_days) || 4;

  // Notifications Inbox Card
  const notifNodes =
    state.notifications.length > 0
      ? state.notifications.map((n) =>
          el(
            "div",
            {
              className: `list-item${n.read ? "" : " unread"}`,
              onClick: () => {
                n.read = true;
                renderNavigation();
                renderCurrentTab();
              },
            },
            [
              el("div", { className: "row-between" }, [
                el("span", { className: "item-title", text: n.title }),
                el("span", {
                  className: `pill ${n.category === "security" ? "pill-danger" : n.category === "request" ? "pill-primary" : "pill-success"}`,
                  text: n.read ? "Đã đọc" : "Mới",
                }),
              ]),
              el("div", { className: "item-meta", text: n.message }),
              el("div", { className: "item-meta", text: formatTime(n.ts) }),
            ]
          )
        )
      : [el("p", { className: "hint", text: "Chưa có thông báo thời gian thực nào trong phiên này." })];

  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("div", { className: "row-between" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: `Thông báo & Sự kiện bảo mật (${unreadCount} chưa đọc)` }),
        unreadCount > 0
          ? el("button", {
              type: "button",
              className: "btn btn-outline btn-sm",
              text: "Đánh dấu tất cả đã đọc",
              onClick: () => {
                for (const n of state.notifications) n.read = true;
                state.unreadSecurity = 0;
                renderNavigation();
                renderCurrentTab();
              },
            })
          : null,
      ]),
      ...notifNodes,
    ])
  );

  // Offline Fail-Open Policy Info Card
  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", text: "Chính sách ngoại tuyến (Fail-Open)" }),
      el("p", {
        className: "hint",
        text: `Ngưỡng hiện hành: ${failOpenDays} ngày (mặc định 4 ngày = 345.600 giây). Khi thiết bị mất kết nối máy chủ liên tục quá ${failOpenDays} ngày, Agent tạm nới lỏng khóa/chặn để tránh gián đoạn học tập nhưng vẫn ghi nhật ký đầy đủ và cảnh báo khi trực tuyến lại.`,
      }),
    ])
  );

  // Change Password Card
  if (!isReadOnly()) {
    const curPwd = el("input", { type: "password", autocomplete: "current-password", placeholder: "Mật khẩu hiện tại" });
    const newPwd = el("input", { type: "password", autocomplete: "new-password", placeholder: "Mật khẩu mới (tối thiểu 10 ký tự)" });
    const cfmPwd = el("input", { type: "password", autocomplete: "new-password", placeholder: "Nhập lại mật khẩu mới" });
    const pwdMsg = el("div", { className: "alert hidden" });

    const pwdForm = el(
      "form",
      {
        className: "stack-md",
        onSubmit: async (ev) => {
          ev.preventDefault();
          pwdMsg.className = "alert hidden";
          if (newPwd.value.length < 10) {
            pwdMsg.className = "alert alert-danger";
            pwdMsg.textContent = "Mật khẩu mới phải có ít nhất 10 ký tự.";
            return;
          }
          if (newPwd.value !== cfmPwd.value) {
            pwdMsg.className = "alert alert-danger";
            pwdMsg.textContent = "Mật khẩu xác nhận không khớp.";
            return;
          }
          try {
            await apiRequest("/api/v1/web/auth/change-password", {
              method: "POST",
              body: { current_password: curPwd.value, new_password: newPwd.value },
            });
            curPwd.value = "";
            newPwd.value = "";
            cfmPwd.value = "";
            pwdMsg.className = "alert alert-success";
            pwdMsg.textContent = "Đổi mật khẩu thành công! Các phiên đăng nhập cũ khác đã bị hủy.";
          } catch (err) {
            pwdMsg.className = "alert alert-danger";
            pwdMsg.textContent = err.message;
          }
        },
      },
      [
        el("div", { className: "field" }, [el("label", { text: "Mật khẩu hiện tại" }), curPwd]),
        el("div", { className: "field" }, [el("label", { text: "Mật khẩu mới (≥ 10 ký tự)" }), newPwd]),
        el("div", { className: "field" }, [el("label", { text: "Xác nhận mật khẩu mới" }), cfmPwd]),
        pwdMsg,
        el("button", { type: "submit", className: "btn btn-primary", text: "Cập nhật mật khẩu" }),
      ]
    );

    container.appendChild(
      el("section", { className: "card stack-md" }, [
        el("h3", { className: "card-title", text: "Đổi mật khẩu tài khoản" }),
        pwdForm,
      ])
    );
  }

  // Account info & mobile logout
  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", text: "Phiên đăng nhập hiện tại" }),
      el("div", {
        className: "item-meta",
        text: `Tài khoản: ${state.user ? state.user.full_name : ""} (${state.user ? state.user.email : ""}) · Vai trò: ${state.user ? state.user.role : ""}`,
      }),
      el("button", {
        type: "button",
        className: "btn btn-danger-soft btn-block",
        text: "Đăng xuất khỏi thiết bị này",
        onClick: performLogout,
      }),
    ])
  );
}

// ---------------------------------------------------------------------------
// Main Tab Dispatcher & Auth Lifecycle
// ---------------------------------------------------------------------------

function renderCurrentTab() {
  const container = document.getElementById("page-content");
  clearNode(container);
  const wrap = el("div", { className: "stack-md" });
  container.appendChild(wrap);

  if (state.activeTab === "overview") renderOverview(wrap);
  else if (state.activeTab === "devices") renderDevices(wrap);
  else if (state.activeTab === "schedule") renderSchedule(wrap);
  else if (state.activeTab === "filters") renderFilters(wrap);
  else if (state.activeTab === "requests") renderRequests(wrap);
  else if (state.activeTab === "reports") renderReports(wrap);
  else if (state.activeTab === "security") renderSecurity(wrap);
}

function showSetupScreen(errorMessage) {
  disconnectWs();
  document.getElementById("shell-view").classList.add("hidden");
  document.getElementById("login-view").classList.add("hidden");
  const setupEl = document.getElementById("setup-view");
  if (setupEl) setupEl.classList.remove("hidden");
  const errEl = document.getElementById("setup-error");
  if (errEl) {
    if (errorMessage) {
      errEl.textContent = errorMessage;
      errEl.classList.remove("hidden");
    } else {
      errEl.classList.add("hidden");
    }
  }
}

function showLoginScreen(errorMessage) {
  disconnectWs();
  document.getElementById("shell-view").classList.add("hidden");
  const setupEl = document.getElementById("setup-view");
  if (setupEl) setupEl.classList.add("hidden");
  document.getElementById("login-view").classList.remove("hidden");
  const errEl = document.getElementById("login-error");
  if (errorMessage) {
    errEl.textContent = errorMessage;
    errEl.classList.remove("hidden");
  } else {
    errEl.classList.add("hidden");
  }
}

function showShellScreen() {
  const setupEl = document.getElementById("setup-view");
  if (setupEl) setupEl.classList.add("hidden");
  document.getElementById("login-view").classList.add("hidden");
  document.getElementById("shell-view").classList.remove("hidden");
  document.getElementById("sidebar-user").textContent = state.user ? `${state.user.full_name} (${state.user.role})` : "Phụ huynh";
  const banner = document.getElementById("readonly-banner");
  if (isReadOnly()) banner.classList.remove("hidden");
  else banner.classList.add("hidden");
}

function handleSessionExpired(message) {
  state.user = null;
  state.csrfToken = "";
  if (state.pauseTickTimer) {
    window.clearInterval(state.pauseTickTimer);
    state.pauseTickTimer = null;
  }
  closeModal();
  showLoginScreen(message);
}

async function performLogout() {
  try {
    await apiRequest("/api/v1/web/auth/logout", { method: "POST", skipAuthRedirect: true });
  } catch {
    // ignore network error on logout
  }
  handleSessionExpired("");
}

function startLoginCountdown(seconds) {
  if (state.lockoutTimer) window.clearInterval(state.lockoutTimer);
  const errEl = document.getElementById("login-error");
  const submitBtn = document.getElementById("login-submit");
  let left = Math.max(1, Math.ceil(seconds));

  const update = () => {
    if (left <= 0) {
      window.clearInterval(state.lockoutTimer);
      state.lockoutTimer = null;
      submitBtn.disabled = false;
      errEl.classList.add("hidden");
      return;
    }
    submitBtn.disabled = true;
    errEl.classList.remove("hidden");
    errEl.textContent = `Tài khoản tạm khóa do đăng nhập sai nhiều lần. Thử lại sau ${left} giây.`;
    left -= 1;
  };
  update();
  state.lockoutTimer = window.setInterval(update, 1000);
}

async function bootstrap() {
  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("modal-backdrop").addEventListener("click", (ev) => {
    if (ev.target.id === "modal-backdrop") closeModal();
  });
  document.getElementById("logout-btn-desktop").addEventListener("click", performLogout);
  document.getElementById("btn-refresh-top").addEventListener("click", () => {
    state.policySavedNotice = "";
    refreshSelectedChildData(false);
  });
  document.getElementById("child-selector").addEventListener("change", (ev) => {
    const nextId = Number(ev.target.value);
    if (nextId && nextId !== state.selectedChildId) {
      state.selectedChildId = nextId;
      state.policyDraft = null;
      state.policySavedNotice = "";
      refreshSelectedChildData(false);
    }
  });

  const setupForm = document.getElementById("setup-form");
  if (setupForm) {
    setupForm.addEventListener("submit", async (ev) => {
      ev.preventDefault();
      const displayName = document.getElementById("setup-name").value.trim();
      const email = document.getElementById("setup-email").value.trim();
      const password = document.getElementById("setup-password").value;
      const confirm = document.getElementById("setup-confirm").value;
      const errEl = document.getElementById("setup-error");
      const btn = document.getElementById("setup-submit");
      errEl.classList.add("hidden");

      if (!displayName || !email || !password) {
        errEl.textContent = "Vui lòng nhập đầy đủ thông tin.";
        errEl.classList.remove("hidden");
        return;
      }
      if (password.length < 10) {
        errEl.textContent = "Mật khẩu cần ít nhất 10 ký tự.";
        errEl.classList.remove("hidden");
        return;
      }
      if (password !== confirm) {
        errEl.textContent = "Mật khẩu xác nhận chưa khớp.";
        errEl.classList.remove("hidden");
        return;
      }

      btn.disabled = true;
      try {
        const res = await apiRequest("/api/v1/web/setup-initial-parent", {
          method: "POST",
          body: { display_name: displayName, email, password },
          skipAuthRedirect: true,
        });
        state.user = res;
        state.csrfToken = res.csrf_token || "";
        document.getElementById("setup-password").value = "";
        document.getElementById("setup-confirm").value = "";
        showShellScreen();
        renderNavigation();
        await loadChildrenAndData();
        connectWs();
      } catch (err) {
        btn.disabled = false;
        if (err.status === 409 || err.status === 403 || err.code === "ALREADY_INITIALIZED") {
          showLoginScreen("Hệ thống đã có tài khoản phụ huynh. Vui lòng đăng nhập.");
          return;
        }
        errEl.textContent = err.message || "Không thể tạo tài khoản phụ huynh.";
        errEl.classList.remove("hidden");
      }
    });
  }

  document.getElementById("login-form").addEventListener("submit", async (ev) => {
    ev.preventDefault();
    const email = document.getElementById("login-email").value.trim();
    const password = document.getElementById("login-password").value;
    const errEl = document.getElementById("login-error");
    const btn = document.getElementById("login-submit");
    errEl.classList.add("hidden");
    btn.disabled = true;
    try {
      const res = await apiRequest("/api/v1/web/auth/login", {
        method: "POST",
        body: { email, password },
        skipAuthRedirect: true,
      });
      state.user = res;
      state.csrfToken = res.csrf_token || "";
      document.getElementById("login-password").value = "";
      showShellScreen();
      renderNavigation();
      await loadChildrenAndData();
      connectWs();
    } catch (err) {
      if (err.status === 429 && err.retryAfter > 0) {
        startLoginCountdown(err.retryAfter);
      } else {
        errEl.textContent = err.message || "Email hoặc mật khẩu không đúng.";
        errEl.classList.remove("hidden");
        btn.disabled = false;
      }
    }
  });

  // Safari / Chrome mobile background resume & network recovery
  document.addEventListener("visibilitychange", () => {
    if (!document.hidden && state.user) {
      if (!state.wsConnected) connectWs();
      refreshSelectedChildData(true);
    }
  });
  window.addEventListener("online", () => {
    if (state.user) {
      state.wsBackoffMs = 1000;
      connectWs();
      refreshSelectedChildData(true);
    }
  });

  // Check first-run setup status before session restore / login
  try {
    const setupRes = await apiRequest("/api/v1/web/setup-status", { skipAuthRedirect: true });
    if (setupRes && setupRes.initialized === false) {
      showSetupScreen("");
      return;
    }
  } catch {
    // Fallback to normal session restore / login flow if status check fails
  }

  // Attempt session restore via existing HttpOnly cookie
  try {
    const me = await apiRequest("/api/v1/web/auth/me", { skipAuthRedirect: true });
    state.user = me;
    state.csrfToken = me.csrf_token || "";
    showShellScreen();
    renderNavigation();
    await loadChildrenAndData();
    connectWs();
  } catch {
    showLoginScreen("");
  }
}

document.addEventListener("DOMContentLoaded", bootstrap);
