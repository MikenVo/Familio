"use strict";

/* ============================================================================
 * Familio Parent Web Dashboard — Mobile-First Vanilla ES6 JS
 * - 100% XSS-safe (zero innerHTML; strict DOM builder using textContent only)
 * - Same-origin Cookie (ogk_session) + X-CSRF-Token on all write requests
 * - Real-time WSS /api/v1/ws/parent with exponential backoff + 7s fallback poll
 * ============================================================================ */

const MAIN_TABS = [
  { id: "overview", label: "Tổng quan", short: "Tổng quan", icon: "⌂" },
  { id: "schedule", label: "Lịch", short: "Lịch", icon: "⏱" },
  { id: "filters", label: "Lọc", short: "Lọc", icon: "🛡" },
  { id: "requests", label: "Yêu cầu", short: "Yêu cầu", icon: "✉", badgeKey: "requests" },
  { id: "reports", label: "Báo cáo", short: "Báo cáo", icon: "📊" },
];

const EXTRA_TABS = [
  { id: "notifications", label: "Thông báo", short: "Thông báo", icon: "🔔", badgeKey: "notifications" },
  { id: "settings", label: "Cài đặt", short: "Cài đặt", icon: "⚙" },
];

const ALL_TABS = [...MAIN_TABS, ...EXTRA_TABS];

const DAYS_VI = ["Thứ 2", "Thứ 3", "Thứ 4", "Thứ 5", "Thứ 6", "Thứ 7", "Chủ nhật"];
const DAYS_SHORT = ["T2", "T3", "T4", "T5", "T6", "T7", "CN"];

const DNS_CATEGORIES = [
  { key: "education", label: "Giáo dục" },
  { key: "entertainment", label: "Giải trí" },
  { key: "social_media", label: "Mạng xã hội" },
  { key: "games", label: "Trò chơi" },
  { key: "inappropriate", label: "Nội dung người lớn" },
  { key: "uncategorized", label: "Chưa phân loại" },
];

const AUDIT_LABELS_VI = {
  // Exact server/main.py audit action keys
  UPDATE_POLICY: "Cập nhật quy tắc sử dụng",
  CREATE_CHILD: "Thêm hồ sơ bé mới",
  UPDATE_CHILD: "Đổi tên hồ sơ bé",
  DELETE_CHILD: "Xóa hồ sơ bé",
  CREATE_ENROLL_CODE: "Tạo mã ghép đôi thiết bị",
  UPDATE_DEVICE: "Đổi tên thiết bị",
  REVOKE_DEVICE: "Thu hồi thiết bị",
  START_PAUSE: "Bật chế độ tạm nghỉ",
  END_PAUSE: "Kết thúc tạm nghỉ",
  CREATE_REWARD_TASK: "Tạo nhiệm vụ thưởng giờ",
  CHILD_DONE_REWARD_TASK: "Con báo đã làm xong nhiệm vụ",
  COMPLETE_REWARD_TASK: "Xác nhận & cộng giờ thưởng",
  DELETE_REWARD_TASK: "Xóa nhiệm vụ thưởng giờ",
  DECIDE_UNLOCK_REQUEST: "Phản hồi yêu cầu xin thêm giờ",
  DISPATCH_COMMAND: "Gửi điều khiển từ xa",
  ADMIN_DISPATCH: "Gửi lệnh quản trị",
  WIPE_CHILD_DATA: "Xóa lịch sử hoạt động của bé",
  CHANGE_PASSWORD: "Đổi mật khẩu tài khoản",
  INITIAL_PARENT_SETUP: "Thiết lập tài khoản phụ huynh",
  CLOCK_SKEW_DETECTED: "Phát hiện lệch đồng hồ hệ thống",
  PARENT_VERIFY_DEVICE: "Xác thực phụ huynh trên máy trẻ",
  PARENT_VERIFY_FAILED: "Nhập sai mật khẩu phụ huynh",
  UNINSTALL_REQUESTED: "Yêu cầu xác thực gỡ cài đặt",
  // Backward-compatible aliases
  POLICY_UPDATE: "Cập nhật quy tắc sử dụng",
  RENAME_CHILD: "Đổi tên hồ sơ bé",
  ENROLL_DEVICE: "Ghép đôi thiết bị mới",
  RENAME_DEVICE: "Đổi tên thiết bị",
  PAUSE_DEVICE: "Bật chế độ tạm nghỉ",
  RESUME_DEVICE: "Kết thúc tạm nghỉ",
  UNLOCK_REQUEST_APPROVED: "Đồng ý xin thêm giờ",
  UNLOCK_REQUEST_REJECTED: "Từ chối xin thêm giờ",
  REMOTE_COMMAND: "Gửi điều khiển từ xa",
};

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
  theme: "light",
  children: [],
  selectedChildId: null,
  activeTab: "overview",
  filterSubTab: "web",
  selectedDay: 0,
  devices: [],
  childApps: [],
  appsRefreshing: false,
  appsRefreshTimer: null,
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
  wsPingTimer: null,
  fallbackPollTimer: null,
  refreshInFlight: false,
  refreshQueued: false,
  refreshDebounceTimer: null,
  refreshDebounceForce: false,
  refreshDebounceSilent: true,
  lastRefreshAt: 0,
  reportRefreshing: false,
  reportRefreshCooldownUntil: 0,
  reportCooldownTimer: null,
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

const FRIENDLY_ERROR_MAP = {
  NETWORK_ERROR: "Không thể kết nối lúc này. Vui lòng thử lại sau.",
  INVALID_CREDENTIALS: "Email hoặc mật khẩu không đúng.",
  INVALID_CURRENT_PASSWORD: "Mật khẩu hiện tại không đúng.",
  ACCOUNT_LOCKED: "Tài khoản tạm khóa do đăng nhập sai nhiều lần. Vui lòng thử lại sau.",
  RATE_LIMITED: "Bạn thao tác hơi nhanh. Vui lòng chờ một lát rồi thử lại.",
  RATE_LIMIT: "Bạn thao tác hơi nhanh. Vui lòng chờ một lát rồi thử lại.",
  SESSION_EXPIRED: "Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.",
  UNAUTHORIZED: "Phiên đăng nhập đã hết hạn. Vui lòng đăng nhập lại.",
  CSRF_INVALID: "Phiên thao tác đã hết hiệu lực. Vui lòng tải lại trang và thử lại.",
  FORBIDDEN: "Bạn không có quyền thực hiện thao tác này.",
  ACCESS_DENIED: "Bạn không có quyền thực hiện thao tác này.",
  POLICY_VERSION_CONFLICT: "Cài đặt vừa thay đổi từ một thiết bị khác. Vui lòng tải lại.",
  VERSION_CONFLICT: "Cài đặt vừa thay đổi từ một thiết bị khác. Vui lòng tải lại.",
  ALREADY_INITIALIZED: "Hệ thống đã có tài khoản phụ huynh. Vui lòng đăng nhập.",
  CHILD_HAS_ACTIVE_DEVICES: "Hồ sơ đang còn thiết bị hoạt động.",
  INVALID_QUOTA: "Hạn mức thời gian không hợp lệ. Vui lòng nhập giá trị từ 0 đến 1440 phút.",
  INVALID_SCHEDULE: "Khung giờ sử dụng không hợp lệ. Vui lòng kiểm tra lại.",
  INVALID_POLICY: "Quy tắc sử dụng chưa hợp lệ. Vui lòng kiểm tra lại.",
  VALIDATION_ERROR: "Thông tin nhập chưa hợp lệ. Vui lòng kiểm tra lại.",
  INVALID_REQUEST: "Yêu cầu chưa hợp lệ. Vui lòng kiểm tra lại thông tin.",
  INVALID_PROFILE: "Tên bé phải từ 1 đến 100 ký tự.",
  INVALID_CHILD_NAME: "Tên bé phải từ 1 đến 100 ký tự.",
  PASSWORD_UNCHANGED: "Mật khẩu mới phải khác mật khẩu hiện tại.",
  PASSWORD_TOO_SHORT: "Mật khẩu mới phải có ít nhất 10 ký tự.",
  INVALID_NEW_PASSWORD: "Mật khẩu mới phải có ít nhất 10 ký tự.",
  NOT_FOUND: "Không tìm thấy dữ liệu yêu cầu.",
  CONFLICT: "Dữ liệu vừa được cập nhật. Vui lòng tải lại và thử lại.",
  ALREADY_DONE: "Yêu cầu này đã được xử lý trước đó.",
};

function friendlyApiErrorMessage(status, code, serverMessage) {
  const key = String(code || "").toUpperCase();
  if (FRIENDLY_ERROR_MAP[key]) {
    return FRIENDLY_ERROR_MAP[key];
  }
  const raw = String(serverMessage || "").trim();
  const hasVietnamese = /[àáảãạăắằẳẵặâấầẩẫậèéẻẽẹêếềểễệìíỉĩịòóỏõọôốồổỗộơớờởỡợùúủũụưứừửữựỳýỷỹỵđ]/i.test(raw);
  const looksTechnical = /^[A-Z0-9_]+$/.test(raw) || /traceback|exception|error_code|http\s+\d|sqlite|pydantic|failed to fetch/i.test(raw);
  if (raw && hasVietnamese && !looksTechnical) {
    return raw;
  }
  if (status === 401) return FRIENDLY_ERROR_MAP.SESSION_EXPIRED;
  if (status === 403) return FRIENDLY_ERROR_MAP.ACCESS_DENIED;
  if (status === 404) return FRIENDLY_ERROR_MAP.NOT_FOUND;
  if (status === 409) return FRIENDLY_ERROR_MAP.CONFLICT;
  if (status === 422 || status === 400) return FRIENDLY_ERROR_MAP.INVALID_REQUEST;
  if (status === 429) return FRIENDLY_ERROR_MAP.RATE_LIMIT;
  return FRIENDLY_ERROR_MAP.NETWORK_ERROR;
}

class ApiError extends Error {
  constructor(status, code, message, retryAfter) {
    super(message || FRIENDLY_ERROR_MAP.NETWORK_ERROR);
    this.status = status;
    this.code = code || "NETWORK_ERROR";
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

  let resp;
  try {
    resp = await fetch(path, {
      method,
      headers,
      body,
      credentials: "same-origin",
    });
  } catch {
    throw new ApiError(0, "NETWORK_ERROR", FRIENDLY_ERROR_MAP.NETWORK_ERROR, 0);
  }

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
    const code = (data && data.error_code) || `ERR_${resp.status}`;
    const msg = friendlyApiErrorMessage(resp.status, code, data && data.message);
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

function clearPairTimers() {
  for (const tid of state.pairTimers) {
    window.clearInterval(tid);
  }
  state.pairTimers = [];
}

function clearChildTimers() {
  if (state.appsRefreshTimer) {
    window.clearTimeout(state.appsRefreshTimer);
    state.appsRefreshTimer = null;
  }
  state.appsRefreshing = false;
  if (state.reportCooldownTimer) {
    window.clearTimeout(state.reportCooldownTimer);
    state.reportCooldownTimer = null;
  }
  state.reportRefreshing = false;
  state.reportRefreshCooldownUntil = 0;
  if (state.refreshDebounceTimer) {
    window.clearTimeout(state.refreshDebounceTimer);
    state.refreshDebounceTimer = null;
  }
  state.refreshDebounceForce = false;
  state.refreshDebounceSilent = true;
}

function clearPolicySavedNotice() {
  if (!state.policySavedNotice) return;
  state.policySavedNotice = "";
  document.querySelectorAll(".policy-saved-banner").forEach((node) => node.remove());
}

function closeModal() {
  clearPairTimers();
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
  const text = state.wsConnected ? "Trực tiếp" : "Đang đồng bộ";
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

function stopWsPing() {
  if (state.wsPingTimer) {
    window.clearInterval(state.wsPingTimer);
    state.wsPingTimer = null;
  }
}

function startWsPing() {
  stopWsPing();
  state.wsPingTimer = window.setInterval(() => {
    if (state.wsSocket && state.wsSocket.readyState === WebSocket.OPEN) {
      try {
        state.wsSocket.send(JSON.stringify({ msg_type: "PING", ts: Math.floor(Date.now() / 1000) }));
      } catch {
        // onclose will reconnect
      }
    }
  }, 25000);
}

function startFallbackPolling() {
  if (state.fallbackPollTimer || !state.user) return;
  // Chỉ polling dự phòng nhẹ khi mất kết nối trực tiếp; khi đang kết nối trực tiếp sẽ cập nhật qua sự kiện đẩy từ máy bé
  state.fallbackPollTimer = window.setInterval(() => {
    if (!state.wsConnected && state.user && !document.hidden) {
      refreshSelectedChildData(true, { light: true });
    }
  }, 15000);
}

function disconnectWs() {
  if (state.wsReconnectTimer) {
    window.clearTimeout(state.wsReconnectTimer);
    state.wsReconnectTimer = null;
  }
  stopWsPing();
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
    startFallbackPolling();
    scheduleWsReconnect();
    return;
  }
  state.wsSocket = ws;

  ws.onopen = () => {
    state.wsConnected = true;
    state.wsBackoffMs = 1000;
    startWsPing();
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
    stopWsPing();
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

function applyTheme(mode) {
  const clean = mode === "dark" ? "dark" : "light";
  state.theme = clean;
  document.documentElement.setAttribute("data-theme", clean);
  try {
    window.localStorage.setItem("familio_theme", clean);
  } catch {
    // ignore storage quota/privacy restrictions
  }
}

function loadSavedTheme() {
  try {
    const saved = window.localStorage.getItem("familio_theme");
    return saved === "dark" ? "dark" : "light";
  } catch {
    return "light";
  }
}

function sanitizeUiText(raw) {
  const txt = String(raw || "").trim();
  if (!txt) return "";
  if (txt.includes("workstation|") || txt.includes("lock_remaining_sec=") || txt.includes("reason=")) {
    return txt.replace(/\s*\([^)]*(?:workstation\||reason=|lock_remaining_sec=)[^)]*\)/gi, "").trim();
  }
  return txt;
}

function matchesSelectedChild(msg) {
  return msg == null || msg.child_id === undefined || msg.child_id === null || Number(msg.child_id) === Number(state.selectedChildId);
}

function scheduleRefresh(delayMs, opts) {
  const options = opts && typeof opts === "object" ? opts : {};
  const wait = typeof delayMs === "number" && delayMs >= 0 ? delayMs : 250;
  if (options.force) state.refreshDebounceForce = true;
  if (options.silent === false) state.refreshDebounceSilent = false;
  if (state.refreshDebounceTimer) {
    window.clearTimeout(state.refreshDebounceTimer);
  }
  state.refreshDebounceTimer = window.setTimeout(() => {
    state.refreshDebounceTimer = null;
    const force = state.refreshDebounceForce;
    const silent = state.refreshDebounceSilent;
    state.refreshDebounceForce = false;
    state.refreshDebounceSilent = true;
    refreshSelectedChildData(silent, { force });
  }, wait);
}

function handleRealtimeEvent(msg) {
  const eventType = String(msg.event || "activity");
  const data = msg.data && typeof msg.data === "object" ? msg.data : {};

  // Background silent events (e.g. live usage update, policy sync ack, observed apps update) refresh silently
  if (eventType === "device_status_updated") {
    if (matchesSelectedChild(msg)) {
      const devId = String(data.device_id || msg.device_id || "");
      const dev = state.devices.find((d) => String(d.device_id) === devId);
      if (dev) {
        if (typeof data.quota_used_sec === "number") dev.quota_used_sec = data.quota_used_sec;
        if (data.status) dev.last_agent_status = String(data.status);
        dev.last_heartbeat_at = Number(msg.ts) || Math.floor(Date.now() / 1000);
      }
      if (state.reports) {
        if (typeof data.today_duration_sec === "number") {
          state.reports.today_duration_sec = data.today_duration_sec;
          const todayDay = String(data.today_day || "");
          if (todayDay && Array.isArray(state.reports.daily_usage)) {
            const existingDay = state.reports.daily_usage.find((d) => String(d.day) === todayDay);
            if (existingDay) {
              existingDay.total_duration_sec = Math.max(Number(existingDay.total_duration_sec) || 0, data.today_duration_sec);
            } else {
              state.reports.daily_usage.push({ day: todayDay, total_duration_sec: data.today_duration_sec });
            }
            state.reports.period_duration_sec = state.reports.daily_usage.reduce(
              (acc, item) => acc + (Number(item.total_duration_sec) || 0),
              0
            );
          }
        }
        if (typeof data.base_daily_quota_sec === "number") state.reports.base_daily_quota_sec = data.base_daily_quota_sec;
        if (typeof data.bonus_quota_sec === "number") state.reports.bonus_quota_sec = data.bonus_quota_sec;
        if (typeof data.effective_daily_quota_sec === "number") state.reports.effective_daily_quota_sec = data.effective_daily_quota_sec;
        if (typeof data.remaining_sec === "number") state.reports.remaining_sec = data.remaining_sec;
        if (typeof data.is_weekend === "boolean") state.reports.is_weekend = data.is_weekend;
      }
      if (state.activeTab === "overview" || state.activeTab === "reports") {
        renderCurrentTab();
      }
    }
    return;
  }
  if (eventType === "quota_updated") {
    if (matchesSelectedChild(msg)) {
      scheduleRefresh(250, { force: true });
    }
    return;
  }
  if (eventType === "device_apps_updated") {
    if (matchesSelectedChild(msg)) {
      if (state.appsRefreshTimer) {
        window.clearTimeout(state.appsRefreshTimer);
        state.appsRefreshTimer = null;
      }
      state.appsRefreshing = false;
      refreshChildAppsOnly();
    }
    return;
  }
  if (
    data.silent === true ||
    (eventType === "command_ack" && ["SYNC_POLICY", "REFRESH_APPS", "REFRESH_STATUS", "REWARD_TASK_CREATED"].includes(String(data.command_type || "").toUpperCase()))
  ) {
    if (matchesSelectedChild(msg)) {
      scheduleRefresh(250, { force: true });
    }
    return;
  }

  const category = String(msg.category || (SECURITY_EVENT_TYPES.has(eventType) ? "security" : "activity"));
  const title = sanitizeUiText(msg.title || "Cập nhật mới");
  const message = sanitizeUiText(msg.message || "");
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

  let targetTab = "notifications";
  if (eventType === "unlock_request" || eventType === "reward_task_child_done") {
    targetTab = "requests";
  } else if (eventType === "app_launched") {
    targetTab = "reports";
  } else if (["device_enrolled", "device_updated", "child_created", "child_updated", "child_deleted"].includes(eventType)) {
    targetTab = "settings";
  } else if (["device_paused", "device_resumed", "locked", "unlocked", "reward_task_created", "reward_task_completed"].includes(eventType)) {
    targetTab = "overview";
  }

  if (matchesSelectedChild(msg)) {
    if (eventType === "reward_task_child_done" && data.task_id) {
      const tid = Number(data.task_id);
      const existing = state.rewardTasks.find((t) => Number(t.task_id) === tid);
      if (existing) {
        existing.status = "CHILD_DONE";
        existing.child_done_at = ts;
      }
    } else if (eventType === "reward_task_completed" && data.task_id) {
      const tid = Number(data.task_id);
      const existing = state.rewardTasks.find((t) => Number(t.task_id) === tid);
      if (existing) {
        existing.status = "COMPLETED";
        existing.completed_at = ts;
      }
    }
  }

  showToast(title, message, category, targetTab);
  renderNavigation();
  renderCurrentTab();
  if (["child_created", "child_updated", "child_deleted", "device_enrolled", "device_updated"].includes(eventType)) {
    loadChildrenAndData();
  } else if (matchesSelectedChild(msg)) {
    scheduleRefresh(250, { force: true });
  }
}

// ---------------------------------------------------------------------------
// Data Loading & Navigation
// ---------------------------------------------------------------------------

function getBadgeCount(badgeKey) {
  if (badgeKey === "requests") {
    const pendingReqs = state.unlockRequests.filter((r) => r.status === "PENDING").length;
    const childDoneTasks = state.rewardTasks.filter((t) => t.status === "CHILD_DONE").length;
    return pendingReqs + childDoneTasks;
  }
  if (badgeKey === "notifications" || badgeKey === "security") {
    return state.notifications.filter((n) => !n.read).length;
  }
  return 0;
}

function renderNavigation() {
  const desktopNav = document.getElementById("desktop-nav");
  const mobileNav = document.getElementById("mobile-nav");
  clearNode(desktopNav);
  clearNode(mobileNav);

  const makeBtn = (tab, isMobile) => {
    const count = tab.badgeKey ? getBadgeCount(tab.badgeKey) : 0;
    const badgeText = count > 99 ? "99+" : count > 0 ? String(count) : "";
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

  for (const tab of ALL_TABS) {
    desktopNav.appendChild(makeBtn(tab, false));
  }
  for (const tab of MAIN_TABS) {
    mobileNav.appendChild(makeBtn(tab, true));
  }

  // Update top-right Notifications (bell) & Settings (gear) buttons
  const notifBtn = document.getElementById("btn-notifications-top");
  const notifDot = document.getElementById("notif-dot-top");
  const settingsBtn = document.getElementById("btn-settings-top");
  const unreadNotifs = getBadgeCount("notifications");
  if (notifBtn) {
    notifBtn.className = `icon-btn${state.activeTab === "notifications" ? " active" : ""}`;
  }
  if (notifDot) {
    if (unreadNotifs > 0) notifDot.classList.remove("hidden");
    else notifDot.classList.add("hidden");
  }
  if (settingsBtn) {
    settingsBtn.className = `icon-btn${state.activeTab === "settings" ? " active" : ""}`;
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
  let normalized = tabId;
  if (normalized === "devices") normalized = "settings";
  if (normalized === "security") normalized = "notifications";
  if (state.activeTab !== normalized) {
    state.policySavedNotice = "";
  }
  state.activeTab = normalized;
  const tabMeta = ALL_TABS.find((t) => t.id === normalized);
  document.getElementById("page-title").textContent = tabMeta ? tabMeta.label : "Familio";
  renderNavigation();
  renderCurrentTab();
  window.scrollTo({ top: 0, behavior: "instant" });
  if (state.user && state.selectedChildId && ["overview", "reports", "requests", "notifications"].includes(normalized)) {
    scheduleRefresh(150, { force: true });
  }
}

async function refreshChildAppsOnly() {
  if (!state.selectedChildId || !state.user) return;
  const cid = state.selectedChildId;
  try {
    const appRes = await apiRequest(`/api/v1/web/children/${cid}/apps`);
    if (state.selectedChildId !== cid) return;
    state.childApps = (appRes && appRes.apps) || [];
    if (state.activeTab === "filters") {
      renderCurrentTab();
    }
  } catch {
    // ignore transient background app refresh error
  }
}

async function loadChildrenAndData() {
  const data = await apiRequest("/api/v1/web/children");
  state.children = data.children || [];
  if (!state.children.some((c) => c.child_id === state.selectedChildId)) {
    state.selectedChildId = state.children.length > 0 ? state.children[0].child_id : null;
  }
  renderChildSelector();
  await refreshSelectedChildData(false, { force: true });
}

async function refreshSelectedChildData(silent, opts) {
  const options = opts && typeof opts === "object" ? opts : {};
  const force = Boolean(options.force);
  const light = Boolean(options.light);

  if (!state.selectedChildId) {
    state.devices = [];
    state.childApps = [];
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

  const nowMs = Date.now();
  if (state.refreshInFlight) {
    if (force || !silent) {
      state.refreshQueued = true;
    }
    return true;
  }
  if (silent && !force && nowMs - state.lastRefreshAt < 2500) {
    return true;
  }

  if (state.refreshDebounceTimer) {
    window.clearTimeout(state.refreshDebounceTimer);
    state.refreshDebounceTimer = null;
    state.refreshDebounceForce = false;
    state.refreshDebounceSilent = true;
  }

  const cid = state.selectedChildId;
  state.refreshInFlight = true;
  state.lastRefreshAt = nowMs;
  try {
    if (light) {
      const results = await Promise.allSettled([
        apiRequest(`/api/v1/web/children/${cid}/devices`),
        apiRequest(`/api/v1/web/children/${cid}/unlock-requests`),
        apiRequest(`/api/v1/web/children/${cid}/reports?days=7`),
        apiRequest(`/api/v1/web/children/${cid}/tasks`),
      ]);
      if (state.selectedChildId !== cid) return true;
      if (results[0].status === "fulfilled") state.devices = results[0].value.devices || [];
      if (results[1].status === "fulfilled") state.unlockRequests = results[1].value.unlock_requests || [];
      if (results[2].status === "fulfilled") state.reports = results[2].value;
      if (results[3].status === "fulfilled") state.rewardTasks = results[3].value.tasks || [];
      syncPauseCountdownTimer();
      renderNavigation();
      renderCurrentTab();
      return !results.every((r) => r.status === "rejected");
    }

    const results = await Promise.allSettled([
      apiRequest(`/api/v1/web/children/${cid}/devices`),
      apiRequest(`/api/v1/web/children/${cid}/policy`),
      apiRequest(`/api/v1/web/children/${cid}/unlock-requests`),
      apiRequest(`/api/v1/web/children/${cid}/reports?days=7`),
      apiRequest(`/api/v1/web/children/${cid}/audit-logs?limit=50&offset=0`),
      apiRequest(`/api/v1/web/children/${cid}/tasks`),
      apiRequest(`/api/v1/web/children/${cid}/apps`),
    ]);
    if (state.selectedChildId !== cid) return true;
    let firstErr = null;
    for (const r of results) {
      if (r.status === "rejected" && !firstErr) firstErr = r.reason;
    }
    if (results[0].status === "fulfilled") state.devices = results[0].value.devices || [];
    if (results[1].status === "fulfilled") {
      const polRes = results[1].value;
      const prevVersion = state.policy ? state.policy.policy_version : null;
      state.policy = polRes;
      if (!state.policyDraft || prevVersion !== polRes.policy_version || state.policyDraft.child_id !== cid) {
        state.policyDraft = deepClone(polRes);
      }
    }
    if (results[2].status === "fulfilled") state.unlockRequests = results[2].value.unlock_requests || [];
    if (results[3].status === "fulfilled") state.reports = results[3].value;
    if (results[4].status === "fulfilled") state.auditLogs = results[4].value.audit_logs || [];
    if (results[5].status === "fulfilled") state.rewardTasks = results[5].value.tasks || [];
    if (results[6].status === "fulfilled") state.childApps = (results[6].value && results[6].value.apps) || [];

    syncPauseCountdownTimer();
    renderNavigation();
    renderCurrentTab();
    const allFailed = results.every((r) => r.status === "rejected");
    if (firstErr && !silent && firstErr.status !== 401 && allFailed) {
      showToast("Không thể tải dữ liệu", firstErr.message || "Không thể kết nối lúc này. Vui lòng thử lại sau.", "security");
    }
    return !allFailed;
  } finally {
    state.refreshInFlight = false;
    if (state.refreshQueued) {
      state.refreshQueued = false;
      scheduleRefresh(250, { force: true });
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
  const childDoneTasks = state.rewardTasks.filter((t) => t.status === "CHILD_DONE");
  const pendingTasks = state.rewardTasks.filter((t) => t.status === "PENDING");
  const todaySec = (state.reports && Number(state.reports.today_duration_sec)) || 0;
  const fallbackDay = new Date().getDay();
  const isWeekend =
    state.reports && typeof state.reports.is_weekend === "boolean"
      ? state.reports.is_weekend
      : fallbackDay === 0 || fallbackDay === 6;
  const rawBaseMin =
    state.policy && state.policy.daily_quota_min
      ? (isWeekend ? state.policy.daily_quota_min.weekend : state.policy.daily_quota_min.weekday)
      : null;
  const parsedBaseMin = rawBaseMin !== null && rawBaseMin !== undefined && rawBaseMin !== "" ? Number(rawBaseMin) : NaN;
  const fallbackBaseMin = Number.isFinite(parsedBaseMin) ? Math.max(0, parsedBaseMin) : 90;
  const bonusSec = Math.max(0, (state.reports && Number(state.reports.bonus_quota_sec)) || 0);
  const rawEffQuota = state.reports ? state.reports.effective_daily_quota_sec : null;
  const parsedEffQuota = rawEffQuota !== null && rawEffQuota !== undefined && rawEffQuota !== "" ? Number(rawEffQuota) : NaN;
  const quotaSec = Number.isFinite(parsedEffQuota)
    ? Math.max(0, parsedEffQuota)
    : Math.max(0, fallbackBaseMin * 60 + bonusSec);
  const remainSec =
    state.reports && typeof state.reports.remaining_sec === "number"
      ? Math.max(0, Number(state.reports.remaining_sec))
      : Math.max(0, quotaSec - todaySec);
  const pct = quotaSec > 0 ? Math.min(100, Math.round((todaySec / quotaSec) * 100)) : (todaySec > 0 ? 100 : 0);
  const bonusMin = Math.round(bonusSec / 60);
  const quotaSubText =
    bonusMin > 0
      ? `Hạn mức hôm nay: ${formatDuration(quotaSec)} (gồm +${bonusMin}p thưởng)`
      : `Hạn mức hôm nay: ${formatDuration(quotaSec)}`;

  container.appendChild(
    el("div", { className: "row-between" }, [
      el("div", {}, [
        el("strong", { text: child.name }),
        el("div", {
          className: "item-meta",
          text: activeDevices.length > 0 ? `${onlineDevices.length}/${activeDevices.length} thiết bị đang trực tuyến` : "Chưa ghép đôi thiết bị nào",
        }),
      ]),
      !isReadOnly()
        ? el("button", {
            type: "button",
            className: "btn btn-primary btn-sm",
            text: "+ Thêm thiết bị",
            onClick: openEnrollModal,
          })
        : null,
    ])
  );

  // Active Pause Mode Banner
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
              text: "Kết thúc",
              onClick: () => resumeDevicePause(d),
            })
          : null,
      ]);
    });
    container.appendChild(el("div", { className: "alert alert-warning stack-sm" }, pauseItems));
  }

  // 4 core metric cards
  const totalWaiting = pendingReqs.length + childDoneTasks.length;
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
        el("div", { className: "stat-sub", text: quotaSubText }),
      ]),
      el("div", { className: "card" }, [
        el("div", { className: "stat-label", text: "Thiết bị trực tuyến" }),
        el("div", { className: "stat-value", text: `${onlineDevices.length}/${activeDevices.length}` }),
        el("div", { className: "stat-sub", text: onlineDevices.length > 0 ? "Đang kết nối" : "Đang ngoại tuyến" }),
      ]),
      el(
        "div",
        {
          className: "card clickable-card",
          onClick: () => switchTab("requests"),
        },
        [
          el("div", { className: "stat-label", text: "Yêu cầu chờ duyệt" }),
          el("div", { className: "stat-value", text: String(totalWaiting) }),
          el("div", {
            className: "stat-sub",
            text: totalWaiting > 0 ? "Bấm để xem & duyệt" : "Không có yêu cầu mới",
          }),
        ]
      ),
    ])
  );

  // Compact Reward Tasks Summary Card (taps through to Yêu cầu)
  const taskSummaryParts = [];
  if (childDoneTasks.length > 0) taskSummaryParts.push(`${childDoneTasks.length} việc con vừa báo xong`);
  if (pendingTasks.length > 0) taskSummaryParts.push(`${pendingTasks.length} việc đang làm`);
  const taskSummaryText =
    taskSummaryParts.length > 0
      ? taskSummaryParts.join(" · ")
      : "Chưa có nhiệm vụ nào đang chờ.";

  container.appendChild(
    el(
      "section",
      {
        className: "card clickable-card",
        onClick: () => switchTab("requests"),
      },
      [
        el("div", { className: "row-between" }, [
          el("div", {}, [
            el("div", { className: "item-title", text: "Nhiệm vụ thưởng giờ" }),
            el("div", { className: "item-meta", text: taskSummaryText }),
          ]),
          el("span", {
            className: `pill ${childDoneTasks.length > 0 ? "pill-warning" : "pill-primary"}`,
            text: childDoneTasks.length > 0 ? "Cần xác nhận →" : "Xem chi tiết →",
          }),
        ]),
      ]
    )
  );

  // 1) TẠM NGHỈ (placed ABOVE emergency controls)
  if (!isReadOnly()) {
    const pauseSelect = el(
      "select",
      { "aria-label": "Chọn thiết bị tạm nghỉ" },
      activeDevices.length > 0
        ? activeDevices.map((d) => {
            const pTag = isDevicePaused(d) ? " · Đang tạm nghỉ" : "";
            return el("option", {
              value: d.device_id,
              text: `${getDeviceDisplayName(d)} (${isDeviceOnline(d) ? "Trực tuyến" : "Ngoại tuyến"}${pTag})`,
            });
          })
        : [el("option", { value: "", text: "Chưa có thiết bị nào" })]
    );

    const getPauseDev = () => activeDevices.find((d) => d.device_id === pauseSelect.value) || null;
    const pauseBtn = el("button", {
      type: "button",
      className: "btn btn-secondary btn-block",
      text: "Tạm nghỉ 2 giờ",
      onClick: () => {
        const dev = getPauseDev();
        if (!dev) {
          showToast("Chưa có thiết bị", "Hãy thêm thiết bị trong mục Cài đặt trước.", "warning");
          return;
        }
        if (isDevicePaused(dev)) resumeDevicePause(dev);
        else startDevicePause(dev, 120);
      },
    });

    const syncPauseBtn = () => {
      const dev = getPauseDev();
      if (dev && isDevicePaused(dev)) {
        pauseBtn.textContent = "Kết thúc tạm nghỉ ngay";
        pauseBtn.className = "btn btn-warning-soft btn-block";
      } else {
        pauseBtn.textContent = "Tạm nghỉ 2 giờ";
        pauseBtn.className = "btn btn-secondary btn-block";
      }
    };
    pauseSelect.addEventListener("change", syncPauseBtn);
    syncPauseBtn();

    container.appendChild(
      el("section", { className: "card stack-sm" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Tạm nghỉ kiểm soát" }),
        el("p", { className: "hint", text: "Tạm dừng đếm giờ, khóa máy và chặn web/ứng dụng trong 2 giờ." }),
        activeDevices.length > 1 ? el("div", { className: "field" }, [pauseSelect]) : null,
        pauseBtn,
      ])
    );
  }

  // Pending unlock requests shortcut
  if (pendingReqs.length > 0) {
    container.appendChild(
      el("section", { className: "card stack-sm" }, [
        el("div", { className: "row-between" }, [
          el("h3", { className: "card-title", style: { margin: "0" }, text: `Xin thêm giờ đang chờ (${pendingReqs.length})` }),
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

  // 2) ĐIỀU KHIỂN KHẨN CẤP (pushed to the VERY BOTTOM to avoid accidental taps)
  if (!isReadOnly()) {
    const emergSelect = el(
      "select",
      { "aria-label": "Chọn thiết bị điều khiển khẩn cấp" },
      activeDevices.length > 0
        ? activeDevices.map((d) =>
            el("option", {
              value: d.device_id,
              text: `${getDeviceDisplayName(d)} (${isDeviceOnline(d) ? "Trực tuyến" : "Ngoại tuyến"})`,
            })
          )
        : [el("option", { value: "", text: "Chưa có thiết bị nào" })]
    );

    const dispatchQuick = (cmdType, labelVi, danger, payload) => {
      const devId = emergSelect.value;
      if (!devId) {
        showToast("Chưa có thiết bị", "Hãy thêm thiết bị trong mục Cài đặt trước.", "warning");
        return;
      }
      openConfirmModal(
        `Xác nhận: ${labelVi}`,
        `Thực hiện "${labelVi}" trên thiết bị đã chọn ngay bây giờ?`,
        labelVi,
        danger,
        async () => {
          await apiRequest(`/api/v1/web/devices/${encodeURIComponent(devId)}/command`, {
            method: "POST",
            body: { type: cmdType, payload: payload || {} },
          });
          showToast("Đã gửi yêu cầu", `"${labelVi}" đang được áp dụng trên máy bé.`, "activity");
          scheduleRefresh(250, { force: true });
        }
      );
    };

    container.appendChild(
      el("section", { className: "card stack-sm" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Điều khiển khẩn cấp" }),
        el("p", { className: "hint", text: "Khóa nhanh, mở khóa hoặc thưởng thêm 15 phút ngay lập tức." }),
        activeDevices.length > 1 ? el("div", { className: "field" }, [emergSelect]) : null,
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
            text: "+15 phút",
            onClick: () => dispatchQuick("ADD_TIME", "Cộng thêm 15 phút", false, { minutes: 15 }),
          }),
        ]),
      ])
    );
  }
}

function startDevicePause(dev, durationMin) {
  const mins = Number(durationMin) || 120;
  const devName = getDeviceDisplayName(dev);
  openConfirmModal(
    `Bật tạm nghỉ ${mins} phút`,
    `Tạm dừng khóa máy, đếm giờ và bộ lọc trên "${devName}" trong ${mins} phút (tự bật lại khi hết giờ)?`,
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
    `Bật lại ngay các quy tắc kiểm soát trên "${devName}"?`,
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
      el("span", { className: "item-meta", text: "Xác nhận xong sẽ tự cộng phút" }),
    ]),
  ];

  if (!ro) {
    const titleInp = el("input", {
      type: "text",
      placeholder: "Ví dụ: Làm xong bài tập Toán, Dọn bàn học…",
      maxlength: "120",
    });
    const minInp = el("input", {
      type: "number",
      min: "1",
      max: "180",
      value: "15",
      style: { maxWidth: "100px" },
      "aria-label": "Số phút thưởng",
    });
    const addBtn = el("button", {
      type: "button",
      className: "btn btn-primary",
      text: "+ Tạo",
      onClick: async () => {
        const title = titleInp.value.trim();
        const rewardMin = Math.max(1, Math.min(180, parseInt(minInp.value || "15", 10) || 15));
        if (!title) {
          showToast("Thiếu tên nhiệm vụ", "Vui lòng nhập việc bé cần làm.", "warning");
          return;
        }
        addBtn.disabled = true;
        try {
          await apiRequest(`/api/v1/web/children/${child.child_id}/tasks`, {
            method: "POST",
            body: { title, reward_min: rewardMin },
          });
          titleInp.value = "";
          showToast("Đã tạo nhiệm vụ", `Đã gửi "${title}" (+${rewardMin} phút) tới máy bé.`, "activity");
          await refreshSelectedChildData(true);
        } catch (err) {
          addBtn.disabled = false;
          showToast("Không tạo được nhiệm vụ", err.message, "security");
        }
      },
    });
    cardChildren.push(el("div", { className: "reward-form-row" }, [titleInp, minInp, addBtn]));
  }

  if (state.rewardTasks.length === 0) {
    cardChildren.push(el("p", { className: "hint", text: "Chưa có nhiệm vụ thưởng giờ nào." }));
  } else {
    const taskList = el("div", { className: "stack-sm" });
    for (const task of state.rewardTasks) {
      const done = task.status === "COMPLETED";
      const childDone = task.status === "CHILD_DONE";
      const rowActions = [];
      if (!ro && !done) {
        rowActions.push(
          el("button", {
            type: "button",
            className: childDone ? "btn btn-primary btn-sm" : "btn btn-success btn-sm",
            text: childDone ? `Xác nhận & cộng +${task.reward_min}p` : `Thưởng ngay (+${task.reward_min}p)`,
            onClick: async () => {
              try {
                await apiRequest(`/api/v1/web/tasks/${task.task_id}/complete`, { method: "POST" });
                showToast("Đã thưởng giờ!", `Đã cộng +${task.reward_min} phút cho "${task.title}".`, "activity");
                await refreshSelectedChildData(true, { force: true });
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
      const pillClass = done ? "pill-success" : childDone ? "pill-warning" : "pill-primary";
      const pillText = done ? `Đã thưởng +${task.reward_min}p` : childDone ? "Con đã báo xong" : `Đang làm · +${task.reward_min}p`;
      const metaText = done
        ? `Đã thưởng lúc ${formatTime(task.completed_at)}`
        : childDone
        ? `Con báo xong lúc ${formatTime(task.child_done_at)} · Chờ ba mẹ xác nhận`
        : `Tạo lúc ${formatTime(task.created_at)}`;

      taskList.appendChild(
        el("div", { className: `list-item${childDone ? " unread" : ""}` }, [
          el("div", { className: "row-between" }, [
            el("span", { className: "item-title", text: task.title }),
            el("span", { className: `pill ${pillClass}`, text: pillText }),
          ]),
          el("div", { className: "item-meta", text: metaText }),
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
      dev.hostname ? el("p", { className: "hint", text: `Tên máy tính gốc: ${dev.hostname}` }) : null,
    ]),
    [el("button", { type: "button", className: "btn btn-outline", text: "Hủy", onClick: closeModal }), saveBtn]
  );
}

// ---------------------------------------------------------------------------
// Tab 2: Thiết bị & Ghép đôi (Devices & Enrollment)
// ---------------------------------------------------------------------------

function renderDevices(container) {
  const child = state.children.find((c) => c.child_id === state.selectedChildId);
  if (!child) return;

  const devSectionChildren = [
    el("div", { className: "row-between" }, [
      el("div", {}, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: `Thiết bị của ${child.name} (${state.devices.length})` }),
        el("div", { className: "item-meta", text: "Ghép đôi qua mã 8 ký tự có hiệu lực 10 phút." }),
      ]),
      !isReadOnly()
        ? el("button", {
            type: "button",
            className: "btn btn-primary btn-sm",
            text: "+ Thêm thiết bị",
            onClick: openEnrollModal,
          })
        : null,
    ]),
  ];

  if (state.devices.length === 0) {
    devSectionChildren.push(
      el("p", { className: "hint", text: `Chưa có thiết bị nào được ghép đôi với ${child.name}.` })
    );
  } else {
    const list = el("div", { className: "stack-sm" });
    for (const dev of state.devices) {
      const online = isDeviceOnline(dev);
      const revoked = dev.status === "REVOKED";
      const paused = isDevicePaused(dev);
      const dispName = getDeviceDisplayName(dev);
      const hostNote = dev.hostname && dev.hostname !== dispName ? ` · Máy: ${dev.hostname}` : "";
      const statusPill = revoked
        ? el("span", { className: "pill pill-danger", text: "Đã gỡ kết nối" })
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
            className: "btn btn-danger-soft btn-sm",
            text: "Thu hồi",
            onClick: () =>
              openConfirmModal(
                "Xác nhận thu hồi thiết bị",
                `Ngắt kết nối và thu hồi thiết bị "${dispName}" khỏi tài khoản gia đình?`,
                "Thu hồi ngay",
                true,
                async () => {
                  await apiRequest(`/api/v1/web/devices/${encodeURIComponent(dev.device_id)}/revoke`, {
                    method: "POST",
                  });
                  showToast("Đã thu hồi thiết bị", `"${dispName}" đã được ngắt kết nối.`, "security");
                  await refreshSelectedChildData(true);
                }
              ),
          })
        );
      }

      list.appendChild(
        el("div", { className: "list-item" }, [
          el("div", { className: "row-between" }, [
            el("div", { className: "item-title", text: dispName }),
            statusPill,
          ]),
          el("div", {
            className: "item-meta",
            text: `Cập nhật gần nhất: ${formatTime(dev.last_heartbeat_at)} · Đã dùng hôm nay: ${formatDuration(dev.quota_used_sec)}${hostNote}`,
          }),
          actions.length > 0 ? el("div", { className: "row-wrap" }, actions) : null,
        ])
      );
    }
    devSectionChildren.push(list);
  }

  container.appendChild(el("section", { className: "card stack-md" }, devSectionChildren));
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

        clearPairTimers();
        const expiresAt = Number(res.expires_at);
        const tickId = window.setInterval(() => {
          const left = Math.max(0, Math.ceil(expiresAt - Date.now() / 1000));
          if (left <= 0) {
            clearPairTimers();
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
              clearPairTimers();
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

async function savePolicyDraft(partialKeys, silentNotice) {
  const draft = ensurePolicyDraft();
  if (!draft || !state.selectedChildId) return;
  const body = { expected_version: state.policy ? state.policy.policy_version : undefined };
  for (const k of partialKeys) {
    body[k] = draft[k];
  }
  try {
    await apiRequest(`/api/v1/web/children/${state.selectedChildId}/policy`, {
      method: "PUT",
      body,
    });
    state.policySavedNotice = "Đã lưu thay đổi";
    if (!silentNotice) {
      showToast("Đã cập nhật", "Quy tắc mới đang được áp dụng cho máy bé.", "activity");
    }
    await refreshSelectedChildData(true);
  } catch (err) {
    if (err.status === 409) {
      openConfirmModal(
        "Dữ liệu vừa được cập nhật",
        "Cài đặt vừa thay đổi từ một thiết bị khác. Tải lại bản mới nhất để tránh ghi đè?",
        "Tải lại bản mới",
        false,
        async () => {
          state.policyDraft = null;
          await refreshSelectedChildData(false);
        }
      );
      return;
    }
    showToast("Không thể lưu thay đổi", err.message, "security");
  }
}

function renderSchedule(container) {
  if (!state.selectedChildId) {
    renderEmptyChildState(container);
    return;
  }
  const draft = ensurePolicyDraft();
  if (!draft) {
    container.appendChild(el("div", { className: "card" }, [el("p", { className: "hint", text: "Chưa có lịch sử dụng cho bé." })]));
    return;
  }
  const ro = isReadOnly();

  if (state.policySavedNotice) {
    container.appendChild(el("div", { className: "alert alert-success policy-saved-banner", text: state.policySavedNotice }));
  }

  // 1. Daily quota card
  const weekdayInp = el("input", {
    type: "number",
    min: "0",
    max: "1440",
    value: String(draft.daily_quota_min.weekday ?? 90),
    disabled: ro,
    onInput: (e) => {
      clearPolicySavedNotice();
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
      clearPolicySavedNotice();
      draft.daily_quota_min.weekend = Math.max(0, Math.min(1440, parseInt(e.target.value || "0", 10) || 0));
    },
  });

  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", style: { margin: "0" }, text: "Giới hạn mỗi ngày (phút)" }),
      el("div", { className: "grid-2" }, [
        el("div", { className: "field" }, [el("label", { text: "Thứ 2 – Thứ 6" }), weekdayInp]),
        el("div", { className: "field" }, [el("label", { text: "Thứ 7 – Chủ nhật" }), weekendInp]),
      ]),
    ])
  );

  // 2. Weekly schedule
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
    daySummary.textContent = `${DAYS_VI[state.selectedDay]} · Cho phép ${(allowedCount * 0.5).toFixed(1)} giờ · Chạm vào ô giờ để bật/tắt`;

    clearNode(slotGrid);
    row.forEach((val, slotIdx) => {
      slotGrid.appendChild(
        el("button", {
          type: "button",
          className: `slot-btn${val === 1 ? " allowed" : ""}`,
          disabled: ro,
          text: slotLabel(slotIdx),
          onClick: () => {
            clearPolicySavedNotice();
            row[slotIdx] = row[slotIdx] === 1 ? 0 : 1;
            renderDaySlots();
          },
        })
      );
    });
  };
  renderDaySlots();

  const applyPreset = (fn) => {
    clearPolicySavedNotice();
    fn(draft.weekly_schedule[state.selectedDay]);
    renderDaySlots();
  };

  const presets = !ro
    ? el("div", { className: "row-wrap" }, [
        el("button", {
          type: "button",
          className: "btn btn-outline btn-sm",
          text: "07:00–21:00",
          onClick: () => applyPreset((r) => { for (let i = 0; i < 48; i++) r[i] = i >= 14 && i < 42 ? 1 : 0; }),
        }),
        el("button", {
          type: "button",
          className: "btn btn-outline btn-sm",
          text: "07:00–22:00",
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
          text: "Áp dụng T2–T6",
          onClick: () => {
            clearPolicySavedNotice();
            const src = draft.weekly_schedule[state.selectedDay].slice();
            for (let d = 0; d < 5; d++) draft.weekly_schedule[d] = src.slice();
            showToast("Đã sao chép", "Đã áp dụng khung giờ này cho Thứ 2 đến Thứ 6.", "activity");
          },
        }),
      ])
    : null;

  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", style: { margin: "0" }, text: "Khung giờ được phép dùng máy" }),
      dayTabs,
      daySummary,
      presets,
      slotGrid,
    ])
  );

  // 3. Compact Group Budgets
  const budgetList = el("div", { className: "stack-sm" });
  const renderBudgets = () => {
    clearNode(budgetList);
    if (draft.app_control.group_budgets.length === 0) {
      budgetList.appendChild(el("p", { className: "hint", text: "Chưa có giới hạn riêng theo nhóm ứng dụng." }));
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
          clearPolicySavedNotice();
          grp.daily_limit_min = Math.max(0, Math.min(1440, parseInt(e.target.value || "0", 10) || 0));
        },
      });
      const unlimCheck = el("input", {
        type: "checkbox",
        checked: unlimited,
        disabled: ro,
        onChange: (e) => {
          clearPolicySavedNotice();
          const parsedLim = parseInt(minInput.value, 10);
          grp.daily_limit_min = e.target.checked ? null : Math.max(0, Number.isFinite(parsedLim) ? parsedLim : 45);
          renderBudgets();
        },
      });
      const appsInput = el("input", {
        type: "text",
        value: appsStr,
        placeholder: "Ví dụ: roblox, minecraft",
        disabled: ro,
        onInput: (e) => {
          clearPolicySavedNotice();
          grp.apps = e.target.value
            .split(",")
            .map((s) => s.trim())
            .filter(Boolean);
        },
      });

      budgetList.appendChild(
        el("div", { className: "list-item" }, [
          el("div", { className: "row-between" }, [
            el("span", { className: "item-title", text: gid }),
            !ro
              ? el("button", {
                  type: "button",
                  className: "btn btn-danger-soft btn-sm",
                  text: "Xóa",
                  onClick: () => {
                    clearPolicySavedNotice();
                    draft.app_control.group_budgets.splice(idx, 1);
                    renderBudgets();
                  },
                })
              : null,
          ]),
          el("label", { className: "check-row" }, [unlimCheck, el("span", { text: "Không giới hạn thời gian" })]),
          !unlimited ? el("div", { className: "field" }, [el("label", { text: "Giới hạn (phút/ngày)" }), minInput]) : null,
          el("div", { className: "field" }, [el("label", { text: "Ứng dụng trong nhóm" }), appsInput]),
        ])
      );
    });
  };
  renderBudgets();

  const addGroupBtn = !ro
    ? el("button", {
        type: "button",
        className: "btn btn-secondary btn-sm",
        text: "+ Thêm nhóm",
        onClick: () => {
          const nameInp = el("input", { type: "text", placeholder: "Ví dụ: hoc_tap hoặc tro_choi" });
          const limInp = el("input", { type: "number", min: "0", max: "1440", value: "45" });
          const unlimCb = el("input", { type: "checkbox" });
          const ok = el("button", {
            type: "button",
            className: "btn btn-primary",
            text: "Thêm",
            onClick: () => {
              const gid = nameInp.value.trim().toLowerCase().replace(/[^a-z0-9_-]/g, "");
              if (!gid) return;
              clearPolicySavedNotice();
              const parsedLim = parseInt(limInp.value, 10);
              draft.app_control.group_budgets.push({
                group_id: gid,
                apps: [],
                daily_limit_min: unlimCb.checked ? null : Math.max(0, Number.isFinite(parsedLim) ? parsedLim : 45),
                kill_on_lock: gid === "games" || gid === "tro_choi",
              });
              closeModal();
              renderBudgets();
            },
          });
          openModal(
            "Thêm nhóm ứng dụng",
            el("div", { className: "stack-md" }, [
              el("div", { className: "field" }, [el("label", { text: "Tên nhóm" }), nameInp]),
              el("label", { className: "check-row" }, [unlimCb, el("span", { text: "Không giới hạn (ví dụ: học tập)" })]),
              el("div", { className: "field" }, [el("label", { text: "Giới hạn phút/ngày" }), limInp]),
            ]),
            [el("button", { type: "button", className: "btn btn-outline", text: "Hủy", onClick: closeModal }), ok]
          );
        },
      })
    : null;

  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("div", { className: "row-between" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Giới hạn riêng theo nhóm" }),
        addGroupBtn,
      ]),
      budgetList,
    ])
  );

  if (!ro) {
    container.appendChild(
      el("button", {
        type: "button",
        className: "btn btn-primary btn-block",
        text: "Lưu lịch sử dụng",
        onClick: () => savePolicyDraft(["daily_quota_min", "weekly_schedule", "app_control"]),
      })
    );
  }
}

// ---------------------------------------------------------------------------
// Tab 3: Lọc (Trang web | Ứng dụng)
// ---------------------------------------------------------------------------

function makeLabelWithHelp(labelText, helpText) {
  const tip = el("div", { className: "help-tip hidden", text: helpText });
  const helpBtn = el("button", {
    type: "button",
    className: "help-btn",
    "aria-label": `Hướng dẫn: ${labelText}`,
    text: "?",
    onClick: () => {
      tip.classList.toggle("hidden");
    },
  });
  return [
    el("div", { className: "label-help-row" }, [el("label", { text: labelText }), helpBtn]),
    tip,
  ];
}

function normalizeBlockedExeSet(list) {
  const s = new Set();
  if (!Array.isArray(list)) return s;
  for (const item of list) {
    if (typeof item === "string" && item.trim()) s.add(item.trim().toLowerCase());
    else if (item && typeof item === "object") {
      const nm = String(item.name || item.exe_name || "").trim().toLowerCase();
      if (nm) s.add(nm);
    }
  }
  return s;
}

function setAppBlockedInDraft(draft, exeName, shouldBlock) {
  const target = String(exeName || "").trim().toLowerCase();
  if (!target) return;
  const current = Array.isArray(draft.app_control.blocked_apps) ? draft.app_control.blocked_apps : [];
  const next = [];
  let found = false;
  for (const item of current) {
    const nm = typeof item === "string" ? item.trim().toLowerCase() : String((item && (item.name || item.exe_name)) || "").trim().toLowerCase();
    if (nm === target) {
      found = true;
      if (shouldBlock) next.push(item);
    } else if (nm) {
      next.push(item);
    }
  }
  if (shouldBlock && !found) {
    next.push(target);
  }
  draft.app_control.mode = "BLOCKLIST";
  draft.app_control.blocked_apps = next;
}

function openManualAddAppModal(draft) {
  const exeInp = el("input", { type: "text", placeholder: "Ví dụ: robloxplayerbeta.exe hoặc game.exe" });
  const addBtn = el("button", {
    type: "button",
    className: "btn btn-primary",
    text: "Chặn ứng dụng này",
    onClick: async () => {
      let raw = exeInp.value.trim().toLowerCase();
      if (!raw) {
        showToast("Thiếu tên tệp", "Nhập tên tệp ứng dụng cần chặn.", "warning");
        return;
      }
      if (!raw.endsWith(".exe")) raw = `${raw}.exe`;
      setAppBlockedInDraft(draft, raw, true);
      closeModal();
      await savePolicyDraft(["app_control"]);
    },
  });
  openModal(
    "Thêm ứng dụng chặn thủ công",
    el("div", { className: "stack-sm" }, [
      el("div", { className: "field" }, [el("label", { text: "Tên tệp ứng dụng (.exe)" }), exeInp]),
      el("p", { className: "hint", text: "Chỉ dùng khi ứng dụng chưa xuất hiện trong danh sách tự động." }),
    ]),
    [el("button", { type: "button", className: "btn btn-outline", text: "Hủy", onClick: closeModal }), addBtn]
  );
}

function renderFilters(container) {
  if (!state.selectedChildId) {
    renderEmptyChildState(container);
    return;
  }
  const draft = ensurePolicyDraft();
  if (!draft) {
    container.appendChild(el("div", { className: "card" }, [el("p", { className: "hint", text: "Chưa có cài đặt bộ lọc." })]));
    return;
  }
  const ro = isReadOnly();
  const dc = draft.dns_control;
  if (!Array.isArray(dc.blocked_categories)) dc.blocked_categories = [];
  if (!Array.isArray(dc.blocked_domains)) dc.blocked_domains = [];
  if (!Array.isArray(dc.allowed_domains)) dc.allowed_domains = [];

  // Segmented control: Trang web | Ứng dụng
  container.appendChild(
    el("div", { className: "seg-control" }, [
      el("button", {
        type: "button",
        className: `seg-btn${state.filterSubTab === "web" ? " active" : ""}`,
        text: "Trang web",
        onClick: () => {
          state.policySavedNotice = "";
          state.filterSubTab = "web";
          renderCurrentTab();
        },
      }),
      el("button", {
        type: "button",
        className: `seg-btn${state.filterSubTab === "apps" ? " active" : ""}`,
        text: "Ứng dụng",
        onClick: () => {
          state.policySavedNotice = "";
          state.filterSubTab = "apps";
          renderCurrentTab();
        },
      }),
    ])
  );

  if (state.policySavedNotice) {
    container.appendChild(el("div", { className: "alert alert-success policy-saved-banner", text: state.policySavedNotice }));
  }

  if (state.filterSubTab === "web") {
    const safeSearchCb = el("input", {
      type: "checkbox",
      checked: dc.enforce_safesearch !== false,
      disabled: ro,
      onChange: (e) => {
        clearPolicySavedNotice();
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
            clearPolicySavedNotice();
            const set = new Set(dc.blocked_categories);
            if (e.target.checked) set.add(cat.key);
            else set.delete(cat.key);
            dc.blocked_categories = Array.from(set);
          },
        });
        return el("label", { className: "check-row" }, [cb, el("span", { text: cat.label })]);
      })
    );

    const blockedDomArea = el("textarea", {
      rows: "3",
      disabled: ro,
      placeholder: "tiktok.com\nfacebook.com",
      value: dc.blocked_domains.join("\n"),
      onInput: (e) => {
        clearPolicySavedNotice();
        dc.blocked_domains = e.target.value
          .split(/[\n,]/)
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean);
      },
    });

    const allowedDomArea = el("textarea", {
      rows: "3",
      disabled: ro,
      placeholder: "khanacademy.org\nhcmus.edu.vn",
      value: dc.allowed_domains.join("\n"),
      onInput: (e) => {
        clearPolicySavedNotice();
        dc.allowed_domains = e.target.value
          .split(/[\n,]/)
          .map((s) => s.trim().toLowerCase())
          .filter(Boolean);
      },
    });

    container.appendChild(
      el("section", { className: "card stack-md" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Lọc trang web" }),
        el("label", { className: "check-row" }, [
          safeSearchCb,
          el("span", { text: "Bật tìm kiếm an toàn (Google, Bing, YouTube)" }),
        ]),
        el("div", { className: "field" }, [el("label", { text: "Chọn nhóm trang web cần chặn" }), catGrid]),
        el("div", { className: "grid-2" }, [
          el("div", { className: "field" }, [
            ...makeLabelWithHelp(
              "Trang web chặn thêm",
              "Mỗi dòng nhập 1 trang web như tiktok.com hoặc facebook.com."
            ),
            blockedDomArea,
          ]),
          el("div", { className: "field" }, [
            ...makeLabelWithHelp(
              "Trang web luôn cho phép",
              "Các trang học tập như khanacademy.org sẽ luôn mở được dù thuộc nhóm đang chặn."
            ),
            allowedDomArea,
          ]),
        ]),
      ])
    );

    if (!ro) {
      container.appendChild(
        el("button", {
          type: "button",
          className: "btn btn-primary btn-block",
          text: "Lưu lọc trang web",
          onClick: () => savePolicyDraft(["dns_control"]),
        })
      );
    }
    return;
  }

  // Sub-tab: Ứng dụng (Friendly list + instant toggle switches)
  const blockedSet = normalizeBlockedExeSet(draft.app_control.blocked_apps);
  const appsMap = new Map();
  for (const app of state.childApps) {
    const exe = String(app.exe_name || "").trim().toLowerCase();
    if (!exe) continue;
    appsMap.set(exe, {
      exe_name: exe,
      display_name: app.display_name || exe.replace(/\.exe$/i, ""),
      is_running: Boolean(app.is_running),
      blocked: blockedSet.has(exe),
      manual: Boolean(app.manual),
    });
  }
  for (const exe of blockedSet) {
    if (!appsMap.has(exe)) {
      appsMap.set(exe, {
        exe_name: exe,
        display_name: exe.replace(/\.exe$/i, "").replace(/\b\w/g, (c) => c.toUpperCase()),
        is_running: false,
        blocked: true,
        manual: true,
      });
    }
  }
  const appItems = Array.from(appsMap.values()).sort((a, b) => {
    if (a.blocked !== b.blocked) return a.blocked ? -1 : 1;
    if (a.is_running !== b.is_running) return a.is_running ? -1 : 1;
    return a.display_name.localeCompare(b.display_name);
  });

  const refreshBtn = el("button", {
    type: "button",
    className: "btn btn-outline btn-sm",
    disabled: state.appsRefreshing,
    text: state.appsRefreshing ? "Đang làm mới…" : "↻ Làm mới",
    onClick: async () => {
      state.appsRefreshing = true;
      renderCurrentTab();
      try {
        await apiRequest(`/api/v1/web/children/${state.selectedChildId}/apps/refresh`, { method: "POST" });
        showToast("Đang cập nhật danh sách", "Đã yêu cầu máy bé gửi danh sách ứng dụng mới nhất.", "activity");
        if (state.appsRefreshTimer) {
          window.clearTimeout(state.appsRefreshTimer);
        }
        state.appsRefreshTimer = window.setTimeout(() => {
          state.appsRefreshTimer = null;
          state.appsRefreshing = false;
          if (state.user) refreshSelectedChildData(true);
        }, 1800);
      } catch (err) {
        if (state.appsRefreshTimer) {
          window.clearTimeout(state.appsRefreshTimer);
          state.appsRefreshTimer = null;
        }
        state.appsRefreshing = false;
        showToast("Không thể làm mới", err.message, "security");
        renderCurrentTab();
      }
    },
  });

  const appRows = [];
  if (appItems.length === 0) {
    appRows.push(el("p", { className: "hint", text: "Chưa ghi nhận ứng dụng nào trên máy bé." }));
  } else {
    for (const app of appItems) {
      const toggleInput = el("input", {
        type: "checkbox",
        className: "switch-input",
        checked: app.blocked,
        disabled: ro,
        "aria-label": `Chặn ${app.display_name}`,
        onChange: async (e) => {
          const nextBlocked = e.target.checked;
          setAppBlockedInDraft(draft, app.exe_name, nextBlocked);
          await savePolicyDraft(["app_control"], true);
          showToast(
            nextBlocked ? "Đã chặn ứng dụng" : "Đã cho phép ứng dụng",
            nextBlocked ? `${app.display_name} sẽ bị chặn trên máy bé.` : `${app.display_name} đã được phép mở lại.`,
            "activity"
          );
        },
      });

      const subText = app.blocked
        ? "Đang chặn"
        : app.is_running
        ? "Đang mở trên máy bé"
        : "Đã mở gần đây";

      appRows.push(
        el("div", { className: "list-item" }, [
          el("div", { className: "row-between" }, [
            el("div", {}, [
              el("div", { className: "item-title", text: app.display_name }),
              el("div", { className: "item-meta", text: subText }),
            ]),
            el("label", { className: "switch-wrap" }, [
              el("span", { className: "switch-label", text: app.blocked ? "Chặn" : "Cho phép" }),
              toggleInput,
              el("span", { className: "switch-track" }),
            ]),
          ]),
        ])
      );
    }
  }

  container.appendChild(
    el("section", { className: "card stack-md" }, [
      el("div", { className: "row-between" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Ứng dụng trên máy bé" }),
        refreshBtn,
      ]),
      el("p", { className: "hint", text: "Chưa thấy ứng dụng? Mở ứng dụng trên máy con rồi bấm Làm mới." }),
      el("div", { className: "stack-sm" }, appRows),
      !ro
        ? el("div", { className: "row-between" }, [
            el("span", { className: "item-meta", text: "Cần chặn theo tên tệp?" }),
            el("button", {
              type: "button",
              className: "btn btn-outline btn-sm",
              text: "+ Thêm thủ công",
              onClick: () => openManualAddAppModal(draft),
            }),
          ])
        : null,
    ])
  );
}

// ---------------------------------------------------------------------------
// Tab 4: Yêu cầu (Xin thêm giờ + Nhiệm vụ thưởng giờ chi tiết)
// ---------------------------------------------------------------------------

function renderRequests(container) {
  if (!state.selectedChildId) {
    renderEmptyChildState(container);
    return;
  }
  const ro = isReadOnly();
  const child = state.children.find((c) => c.child_id === state.selectedChildId);

  // Section 1: Xin thêm giờ
  const reqSectionChildren = [
    el("div", { className: "row-between" }, [
      el("h3", { className: "card-title", style: { margin: "0" }, text: `Xin thêm giờ (${state.unlockRequests.length})` }),
    ]),
  ];

  if (state.unlockRequests.length === 0) {
    reqSectionChildren.push(el("p", { className: "hint", text: "Chưa có yêu cầu xin thêm giờ nào." }));
  } else {
    const list = el("div", { className: "stack-sm" });
    for (const req of state.unlockRequests) {
      const isPending = req.status === "PENDING";
      const statusPill =
        req.status === "APPROVED"
          ? el("span", { className: "pill pill-success", text: `Đã đồng ý (+${req.granted_minutes || req.requested_minutes}p)` })
          : req.status === "REJECTED"
          ? el("span", { className: "pill pill-danger", text: "Đã từ chối" })
          : el("span", { className: "pill pill-warning", text: "Chờ duyệt" });

      const reasonText = (req.reason || "").trim() || "(Bé không ghi lý do)";
      const devLabel = req.device_name || req.display_name || "Máy tính của bé";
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
              approve ? "Đã đồng ý thêm giờ" : "Đã từ chối yêu cầu",
              approve ? `Đã cộng +${reqMins} phút cho máy bé.` : "Đã gửi phản hồi tới máy bé.",
              "activity"
            );
            await refreshSelectedChildData(true, { force: true });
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
        el("div", { className: `list-item${isPending ? " unread" : ""}` }, [
          el("div", { className: "row-between" }, [
            el("span", { className: "item-title", text: `Xin thêm ${req.requested_minutes || 15} phút` }),
            statusPill,
          ]),
          el("div", { className: "item-meta", text: `${formatTime(req.ts)} · ${devLabel}` }),
          el("div", { className: "reason-box", text: reasonText }),
          actionRow.length > 0 ? el("div", { className: "row-wrap" }, actionRow) : null,
        ])
      );
    }
    reqSectionChildren.push(list);
  }
  container.appendChild(el("section", { className: "card stack-md" }, reqSectionChildren));

  // Section 2: Nhiệm vụ thưởng giờ chi tiết
  if (child) {
    renderRewardTasksCard(container, child);
  }
}

// ---------------------------------------------------------------------------
// Tab 5: Báo cáo (Everyday Vietnamese + Single Xuất ▾ Dropdown)
// ---------------------------------------------------------------------------

function formatFriendlyAuditAction(action) {
  const key = String(action || "").toUpperCase();
  return AUDIT_LABELS_VI[key] || "Cập nhật hệ thống";
}

async function handleManualReportRefresh(cid) {
  if (!cid || state.reportRefreshing || Date.now() < state.reportRefreshCooldownUntil) {
    return;
  }
  state.reportRefreshing = true;
  renderCurrentTab();
  try {
    if (!isReadOnly()) {
      await apiRequest(`/api/v1/web/children/${cid}/refresh`, { method: "POST" });
    }
    const ok = await refreshSelectedChildData(true, { force: true });
    if (ok === false) {
      showToast("Chưa thể cập nhật", "Không thể làm mới số liệu lúc này. Vui lòng thử lại.", "warning");
    } else {
      showToast("Đã cập nhật", "Đã cập nhật số liệu mới nhất.", "activity");
    }
  } catch (err) {
    showToast("Chưa thể cập nhật", "Không thể làm mới số liệu lúc này. Vui lòng thử lại.", "warning");
  } finally {
    state.reportRefreshing = false;
    state.reportRefreshCooldownUntil = Date.now() + 2500;
    renderCurrentTab();
    if (state.reportCooldownTimer) {
      window.clearTimeout(state.reportCooldownTimer);
    }
    state.reportCooldownTimer = window.setTimeout(() => {
      state.reportCooldownTimer = null;
      if (state.activeTab === "reports") {
        renderCurrentTab();
      }
    }, 2600);
  }
}

function renderReports(container) {
  if (!state.selectedChildId) {
    renderEmptyChildState(container);
    return;
  }
  const rep = state.reports;
  const cid = state.selectedChildId;
  const child = state.children.find((c) => c.child_id === cid);

  // Single Export dropdown: Xuất ▾ (CSV / PDF)
  const menu = el("div", { className: "dropdown-menu hidden" }, [
    el("a", {
      className: "dropdown-item",
      href: cid ? `/api/v1/web/children/${cid}/reports/export?days=7` : "#",
      download: `familio_bao_cao_${cid || 0}_7ngay.csv`,
      text: "Xuất bảng tính (CSV)",
      onClick: () => menu.classList.add("hidden"),
    }),
    el("button", {
      type: "button",
      className: "dropdown-item",
      text: "Lưu / In PDF",
      onClick: () => {
        menu.classList.add("hidden");
        window.print();
      },
    }),
  ]);

  const inCooldown = Date.now() < state.reportRefreshCooldownUntil;
  const refreshBtn = el("button", {
    type: "button",
    className: "btn btn-secondary btn-sm",
    text: state.reportRefreshing ? "Đang cập nhật..." : "Cập nhật",
    disabled: state.reportRefreshing || inCooldown,
    onClick: () => handleManualReportRefresh(cid),
  });

  const exportDropdown = el("div", { className: "dropdown-wrap no-print" }, [
    el("button", {
      type: "button",
      className: "btn btn-secondary btn-sm",
      text: "Xuất ▾",
      onClick: (ev) => {
        ev.stopPropagation();
        menu.classList.toggle("hidden");
      },
    }),
    menu,
  ]);

  const reportActions = el("div", { className: "row-wrap no-print" }, [refreshBtn, exportDropdown]);

  container.appendChild(
    el("div", { className: "row-between" }, [
      el("strong", { text: `Báo cáo 7 ngày${child ? ` — ${child.name}` : ""}` }),
      reportActions,
    ])
  );

  if (rep) {
    const blocked = rep.blocked_summary || { blocked_app: 0, blocked_domain: 0, total_blocked: 0 };
    container.appendChild(
      el("div", { className: "grid-stats" }, [
        el("div", { className: "card" }, [
          el("div", { className: "stat-label", text: "Hôm nay" }),
          el("div", { className: "stat-value", text: formatDuration(rep.today_duration_sec) }),
        ]),
        el("div", { className: "card" }, [
          el("div", { className: "stat-label", text: "Tổng 7 ngày" }),
          el("div", { className: "stat-value", text: formatDuration(rep.period_duration_sec) }),
        ]),
        el("div", { className: "card" }, [
          el("div", { className: "stat-label", text: "Ứng dụng đã chặn" }),
          el("div", { className: "stat-value", text: String(blocked.blocked_app) }),
        ]),
        el("div", { className: "card" }, [
          el("div", { className: "stat-label", text: "Trang web đã chặn" }),
          el("div", { className: "stat-value", text: String(blocked.blocked_domain) }),
        ]),
      ])
    );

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
        : el("p", { className: "hint", text: "Chưa có dữ liệu sử dụng trong 7 ngày qua." });

    container.appendChild(
      el("section", { className: "card" }, [
        el("h3", { className: "card-title", text: "Thời gian dùng máy theo ngày" }),
        chartEl,
      ])
    );

    const topApps = rep.top_apps || [];
    const topDomains = rep.top_domains || [];

    const appCard = el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", text: "Ứng dụng dùng nhiều" }),
      ...(topApps.length > 0
        ? topApps.map((a, i) =>
            el("div", { className: "row-between" }, [
              el("span", { text: `${i + 1}. ${String(a.subject || "").replace(/\.exe$/i, "")}` }),
              el("span", { className: "pill pill-primary", text: formatDuration(a.total_duration_sec) }),
            ])
          )
        : [el("p", { className: "hint", text: "Chưa có dữ liệu ứng dụng." })]),
    ]);

    const domainCard = el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", text: "Trang web truy cập nhiều" }),
      ...(topDomains.length > 0
        ? topDomains.map((d, i) =>
            el("div", { className: "row-between" }, [
              el("span", { text: `${i + 1}. ${d.subject}` }),
              el("span", { className: "pill pill-muted", text: `${d.count} lượt` }),
            ])
          )
        : [el("p", { className: "hint", text: "Chưa có dữ liệu trang web." })]),
    ]);

    container.appendChild(el("div", { className: "grid-2" }, [appCard, domainCard]));
  }

  // Friendly Change History (ZERO IP addresses, ZERO raw JSON)
  const auditNodes =
    state.auditLogs.length > 0
      ? state.auditLogs.slice(0, 20).map((log) => {
          const roleText = log.actor_role === "child" || log.actor_role === "device" ? "Máy bé" : "Phụ huynh";
          return el("div", { className: "list-item" }, [
            el("div", { className: "row-between" }, [
              el("span", { className: "item-title", text: formatFriendlyAuditAction(log.action) }),
              el("span", { className: "pill pill-muted", text: roleText }),
            ]),
            el("div", { className: "item-meta", text: formatTime(log.created_at) }),
          ]);
        })
      : [el("p", { className: "hint", text: "Chưa có thay đổi nào được ghi nhận." })];

  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", text: "Lịch sử thay đổi gần đây" }),
      ...auditNodes,
    ])
  );
}

function openTwoStepWipeModal(childId) {
  const confirmInput = el("input", { type: "text", placeholder: "Nhập chữ XOA để xác nhận" });
  const delBtn = el("button", {
    type: "button",
    className: "btn btn-danger",
    disabled: true,
    text: "Xóa vĩnh viễn lịch sử",
    onClick: async () => {
      delBtn.disabled = true;
      try {
        await apiRequest(`/api/v1/web/children/${childId}/data`, { method: "DELETE" });
        closeModal();
        showToast("Đã xóa lịch sử", "Toàn bộ lịch sử hoạt động của bé đã được xóa sạch.", "security");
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
    "Xác nhận xóa lịch sử hoạt động",
    el("div", { className: "stack-md" }, [
      el("p", {
        style: { margin: "0" },
        text: "Hành động này sẽ xóa toàn bộ lịch sử hoạt động của bé trên hệ thống và máy trẻ (không làm mất kết nối ghép đôi).",
      }),
      el("div", { className: "field" }, [el("label", { text: "Nhập XOA vào ô bên dưới để xác nhận" }), confirmInput]),
    ]),
    [el("button", { type: "button", className: "btn btn-outline", text: "Hủy", onClick: closeModal }), delBtn]
  );
}

// ---------------------------------------------------------------------------
// Topbar Icon 1: Thông báo (Friendly Parent Notifications — ZERO IP/Tech Logs)
// ---------------------------------------------------------------------------

function renderNotifications(container) {
  const unreadCount = state.notifications.filter((n) => !n.read).length;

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
              n.message ? el("div", { className: "item-meta", text: n.message }) : null,
              el("div", { className: "item-meta", text: formatTime(n.ts) }),
            ]
          )
        )
      : [el("p", { className: "hint", text: "Chưa có thông báo mới nào." })];

  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("div", { className: "row-between" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: `Thông báo (${unreadCount} chưa đọc)` }),
        unreadCount > 0
          ? el("button", {
              type: "button",
              className: "btn btn-outline btn-sm",
              text: "Đánh dấu đã đọc",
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
}

// ---------------------------------------------------------------------------
// Topbar Icon 2: Cài đặt (Hồ sơ bé + Thiết bị + Quyền riêng tư + Tài khoản)
// ---------------------------------------------------------------------------

function renderSettings(container) {
  const ro = isReadOnly();
  const cid = state.selectedChildId;

  // 1. Hồ sơ bé
  const childRows = [];
  if (state.children.length === 0) {
    childRows.push(el("p", { className: "hint", text: "Chưa có hồ sơ bé nào. Hãy bấm + Thêm bé hoặc + Thêm thiết bị." }));
  } else {
    for (const c of state.children) {
      const isSelected = c.child_id === cid;
      childRows.push(
        el("div", { className: `list-item${isSelected ? " unread" : ""}` }, [
          el("div", { className: "row-between" }, [
            el("span", { className: "item-title", text: c.name }),
            isSelected ? el("span", { className: "pill pill-primary", text: "Đang xem" }) : null,
          ]),
          !ro
            ? el("div", { className: "row-wrap" }, [
                !isSelected
                  ? el("button", {
                      type: "button",
                      className: "btn btn-secondary btn-sm",
                      text: "Chọn xem",
                      onClick: () => {
                        clearChildTimers();
                        state.selectedChildId = c.child_id;
                        state.policyDraft = null;
                        state.policySavedNotice = "";
                        renderChildSelector();
                        refreshSelectedChildData(false);
                      },
                    })
                  : null,
                el("button", {
                  type: "button",
                  className: "btn btn-outline btn-sm",
                  text: "Đổi tên",
                  onClick: () => openRenameChildModal(c),
                }),
                el("button", {
                  type: "button",
                  className: "btn btn-danger-soft btn-sm",
                  text: "Xóa hồ sơ",
                  onClick: () => openDeleteChildModal(c),
                }),
              ])
            : null,
        ])
      );
    }
  }

  container.appendChild(
    el("section", { className: "card stack-md" }, [
      el("div", { className: "row-between" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: `Hồ sơ bé (${state.children.length})` }),
        !ro
          ? el("button", {
              type: "button",
              className: "btn btn-secondary btn-sm",
              text: "+ Thêm bé",
              onClick: openAddChildModal,
            })
          : null,
      ]),
      el("div", { className: "stack-sm" }, childRows),
    ])
  );

  // 2. Thiết bị đã ghép đôi
  renderDevices(container);

  // 2.5. Giao diện Sáng / Tối
  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("div", { className: "row-between" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Giao diện" }),
        el("span", { className: "item-meta", text: state.theme === "dark" ? "Đang dùng chế độ Tối" : "Đang dùng chế độ Sáng" }),
      ]),
      el("div", { className: "seg-control" }, [
        el("button", {
          type: "button",
          className: `seg-btn${state.theme === "light" ? " active" : ""}`,
          text: "☀ Sáng",
          onClick: () => {
            applyTheme("light");
            renderCurrentTab();
          },
        }),
        el("button", {
          type: "button",
          className: `seg-btn${state.theme === "dark" ? " active" : ""}`,
          text: "🌙 Tối",
          onClick: () => {
            applyTheme("dark");
            renderCurrentTab();
          },
        }),
      ]),
    ])
  );

  // 3. Xóa lịch sử hoạt động (nếu có bé đang chọn)
  if (!ro && cid) {
    container.appendChild(
      el("section", { className: "card stack-sm" }, [
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Quyền riêng tư dữ liệu" }),
        el("p", {
          className: "hint",
          text: "Lịch sử hoạt động tự động xóa sau 90 ngày. Bạn có thể xóa ngay toàn bộ lịch sử hoạt động của bé đang chọn.",
        }),
        el("button", {
          type: "button",
          className: "btn btn-danger-soft",
          text: "Xóa toàn bộ lịch sử của bé",
          onClick: () => openTwoStepWipeModal(cid),
        }),
      ])
    );
  }

  // 4. Đổi mật khẩu tài khoản
  if (!ro) {
    const curPwd = el("input", { type: "password", autocomplete: "current-password", placeholder: "Mật khẩu hiện tại" });
    const newPwd = el("input", { type: "password", autocomplete: "new-password", placeholder: "Mật khẩu mới (ít nhất 10 ký tự)" });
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
            pwdMsg.textContent = "Đổi mật khẩu thành công!";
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
        el("h3", { className: "card-title", style: { margin: "0" }, text: "Đổi mật khẩu" }),
        pwdForm,
      ])
    );
  }

  // 5. Tài khoản & Đăng xuất
  const accountTitle = isReadOnly() ? "Tài khoản của bé" : "Tài khoản phụ huynh";
  container.appendChild(
    el("section", { className: "card stack-sm" }, [
      el("h3", { className: "card-title", style: { margin: "0" }, text: accountTitle }),
      el("div", {
        className: "item-meta",
        text: `${state.user ? state.user.full_name : ""} (${state.user ? state.user.email : ""})`,
      }),
      el("button", {
        type: "button",
        className: "btn btn-danger-soft btn-block",
        text: "Đăng xuất",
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
  else if (state.activeTab === "schedule") renderSchedule(wrap);
  else if (state.activeTab === "filters") renderFilters(wrap);
  else if (state.activeTab === "requests") renderRequests(wrap);
  else if (state.activeTab === "reports") renderReports(wrap);
  else if (state.activeTab === "notifications") renderNotifications(wrap);
  else if (state.activeTab === "settings") renderSettings(wrap);
  else renderOverview(wrap);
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
  const roleLabels = { parent: "Phụ huynh", "child-view": "Chỉ xem", admin: "Quản trị" };
  const roleVi = state.user ? (roleLabels[state.user.role] || "Phụ huynh") : "Phụ huynh";
  document.getElementById("sidebar-user").textContent = state.user ? `${state.user.full_name} · ${roleVi}` : "Phụ huynh";
  const banner = document.getElementById("readonly-banner");
  if (isReadOnly()) banner.classList.remove("hidden");
  else banner.classList.add("hidden");
}

function handleSessionExpired(message) {
  state.user = null;
  state.csrfToken = "";
  state.policySavedNotice = "";
  if (state.pauseTickTimer) {
    window.clearInterval(state.pauseTickTimer);
    state.pauseTickTimer = null;
  }
  clearChildTimers();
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
  applyTheme(loadSavedTheme());
  document.getElementById("modal-close").addEventListener("click", closeModal);
  document.getElementById("modal-backdrop").addEventListener("click", (ev) => {
    if (ev.target.id === "modal-backdrop") closeModal();
  });
  document.getElementById("logout-btn-desktop").addEventListener("click", performLogout);
  const notifTopBtn = document.getElementById("btn-notifications-top");
  if (notifTopBtn) {
    notifTopBtn.addEventListener("click", () => switchTab("notifications"));
  }
  const settingsTopBtn = document.getElementById("btn-settings-top");
  if (settingsTopBtn) {
    settingsTopBtn.addEventListener("click", () => switchTab("settings"));
  }
  document.addEventListener("click", () => {
    document.querySelectorAll(".dropdown-menu").forEach((m) => m.classList.add("hidden"));
  });
  document.getElementById("child-selector").addEventListener("change", (ev) => {
    const nextId = Number(ev.target.value);
    if (nextId && nextId !== state.selectedChildId) {
      clearChildTimers();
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
