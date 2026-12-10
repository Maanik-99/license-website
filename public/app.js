const state = {
  licenses: [],
  logs: [],
  stats: { total: 0, active: 0, pending: 0, paused: 0, expired: 0, revoked: 0 },
  filter: "all",
  search: "",
  clockOffsetMs: 0,
  activeModalId: null,
  modalMode: "adjust"
};

const loginView = document.getElementById("loginView");
const appView = document.getElementById("appView");
const loginForm = document.getElementById("loginForm");
const loginPassword = document.getElementById("loginPassword");
const loginError = document.getElementById("loginError");
const serverUrlLabel = document.getElementById("serverUrlLabel");
const copyServerUrlBtn = document.getElementById("copyServerUrlBtn");
const refreshBtn = document.getElementById("refreshBtn");
const logoutBtn = document.getElementById("logoutBtn");

const createForm = document.getElementById("createForm");
const presetRow = document.getElementById("presetRow");
const createDays = document.getElementById("createDays");
const createHours = document.getElementById("createHours");
const createMinutes = document.getElementById("createMinutes");
const createMode = document.getElementById("createMode");
const createMaxDevices = document.getElementById("createMaxDevices");
const createLabel = document.getElementById("createLabel");
const createCount = document.getElementById("createCount");
const createCustomKey = document.getElementById("createCustomKey");
const customKeyField = document.getElementById("customKeyField");
const createdBanner = document.getElementById("createdBanner");

const licenseList = document.getElementById("licenseList");
const logsList = document.getElementById("logsList");
const filterTabs = document.getElementById("filterTabs");
const searchInput = document.getElementById("searchInput");

const timeModal = document.getElementById("timeModal");
const modalKeyText = document.getElementById("modalKeyText");
const closeModalBtn = document.getElementById("closeModalBtn");
const toastEl = document.getElementById("toast");

let toastTimer = null;
function showToast(msg) {
  toastEl.textContent = msg;
  toastEl.classList.remove("hidden");
  clearTimeout(toastTimer);
  toastTimer = setTimeout(() => toastEl.classList.add("hidden"), 2600);
}

function escapeHtml(str) {
  return String(str || "")
    .replace(/&/g, "&amp;")
    .replace(/</g, "&lt;")
    .replace(/>/g, "&gt;")
    .replace(/"/g, "&quot;");
}

function formatDuration(ms) {
  const totalSec = Math.max(0, Math.floor(ms / 1000));
  const d = Math.floor(totalSec / 86400);
  const h = Math.floor((totalSec % 86400) / 3600);
  const m = Math.floor((totalSec % 3600) / 60);
  const s = totalSec % 60;
  const parts = [];
  if (d > 0) parts.push(`${d}d`);
  if (h > 0 || d > 0) parts.push(`${String(h).padStart(2, "0")}h`);
  parts.push(`${String(m).padStart(2, "0")}m`);
  parts.push(`${String(s).padStart(2, "0")}s`);
  return parts.join(" ");
}

function formatDateTime(ts) {
  if (!ts) return "-";
  return new Date(ts).toLocaleString();
}

async function api(url, options = {}) {
  const res = await fetch(url, {
    credentials: "include",
    headers: { "Content-Type": "application/json", ...(options.headers || {}) },
    ...options
  });
  const data = await res.json().catch(() => ({}));
  if (res.status === 401 && url !== "/api/admin/login") {
    showLogin();
    throw new Error("Session expired. Please log in again.");
  }
  if (!res.ok || data.ok === false) {
    throw new Error(data.error || `Request failed (${res.status})`);
  }
  return data;
}

function showLogin() {
  appView.classList.add("hidden");
  loginView.classList.remove("hidden");
}

function showApp() {
  loginView.classList.add("hidden");
  appView.classList.remove("hidden");
  serverUrlLabel.textContent = `Online · ${window.location.origin}`;
}

function serverNow() {
  return Date.now() + state.clockOffsetMs;
}

function liveStatus(lic) {
  const now = serverNow();
  if (lic.revoked) return { state: "revoked", remainingMs: 0 };
  if (lic.paused) return { state: "paused", remainingMs: lic.remainingMs || 0 };
  if (lic.state === "pending" && !lic.activatedAt) return { state: "pending", remainingMs: lic.remainingMs || lic.durationMs || 0 };
  if (lic.expiresAt) {
    const rem = Math.max(0, lic.expiresAt - now);
    return { state: rem <= 0 ? "expired" : "active", remainingMs: rem };
  }
  return { state: lic.state || "expired", remainingMs: 0 };
}

function renderStats() {
  const counts = { total: state.licenses.length, active: 0, pending: 0, paused: 0, dead: 0 };
  for (const lic of state.licenses) {
    const st = liveStatus(lic).state;
    if (st === "active") counts.active++;
    else if (st === "pending") counts.pending++;
    else if (st === "paused") counts.paused++;
    else counts.dead++;
  }
  document.getElementById("statTotal").textContent = counts.total;
  document.getElementById("statActive").textContent = counts.active;
  document.getElementById("statPending").textContent = counts.pending;
  document.getElementById("statPaused").textContent = counts.paused;
  document.getElementById("statDead").textContent = counts.dead;
}

function renderLogs() {
  if (!state.logs.length) {
    logsList.innerHTML = `<div class="empty-state">No events yet. Create a key to get started.</div>`;
    return;
  }
  logsList.innerHTML = state.logs
    .map(
      (l) => `
      <div class="log-item">
        <div class="log-top">
          <span class="cyan">${escapeHtml(l.key)}</span>
          <span class="muted">${escapeHtml(new Date(l.ts).toLocaleTimeString())}</span>
        </div>
        <div>${escapeHtml(l.message)}</div>
      </div>`
    )
    .join("");
}

function getTimerDisplay(lic) {
  const live = liveStatus(lic);
  if (live.state === "active") {
    return {
      main: formatDuration(live.remainingMs),
      cls: "countdown-text",
      color: "var(--green)",
      sub: `Expires: ${formatDateTime(lic.expiresAt)}`
    };
  }
  if (live.state === "pending") {
    return {
      main: `${formatDuration(live.remainingMs)} ready`,
      cls: "countdown-text",
      color: "var(--cyan)",
      sub: "Starts on user's first login"
    };
  }
  if (live.state === "paused") {
    return {
      main: `${formatDuration(live.remainingMs)} frozen`,
      cls: "countdown-text",
      color: "var(--amber)",
      sub: "Paused — click Resume to continue"
    };
  }
  if (live.state === "revoked") {
    return {
      main: "REVOKED",
      cls: "countdown-text",
      color: "var(--red)",
      sub: "Blocked by admin"
    };
  }
  return {
    main: "EXPIRED",
    cls: "countdown-text",
    color: "var(--red)",
    sub: lic.expiresAt ? `Ended: ${formatDateTime(lic.expiresAt)}` : "Time ran out"
  };
}

function renderLicenses() {
  const q = state.search.trim().toLowerCase();
  const filtered = state.licenses.filter((lic) => {
    const liveState = liveStatus(lic).state;
    if (state.filter !== "all" && liveState !== state.filter) return false;
    if (q) {
      const hay = `${lic.key} ${lic.label || ""}`.toLowerCase();
      if (!hay.includes(q)) return false;
    }
    return true;
  });

  if (!filtered.length) {
    licenseList.innerHTML = `<div class="empty-state">No licenses match this filter.</div>`;
    return;
  }

  licenseList.innerHTML = filtered
    .map((lic) => {
      const live = liveStatus(lic);
      const timer = getTimerDisplay(lic);
      const devCount = (lic.devices || []).length;
      const devLimit = lic.maxDevices === 0 ? "∞" : lic.maxDevices;
      const lastIp = devCount ? lic.devices[devCount - 1].ip : null;

      return `
      <div class="lic-card state-${live.state}" data-id="${escapeHtml(lic.id)}">
        <div>
          <div class="lic-key-line">
            <span class="lic-key">${escapeHtml(lic.key)}</span>
            <span class="badge ${live.state}" data-role="badge">${live.state}</span>
            <button type="button" class="qbtn" data-action="copy" data-key="${escapeHtml(lic.key)}">Copy</button>
          </div>
          <div class="lic-meta">
            <span>Note: <strong>${escapeHtml(lic.label || "No label")}</strong></span>
            <span>Devices: <strong>${devCount}/${devLimit}</strong>${lastIp ? ` (${escapeHtml(lastIp)})` : ""}</span>
            <span>Checks: <strong>${lic.totalChecks || 0}</strong></span>
          </div>
        </div>

        <div class="lic-timer-col">
          <div class="${timer.cls}" style="color:${timer.color}" data-role="countdown">${escapeHtml(timer.main)}</div>
          <div class="countdown-sub" data-role="sub">${escapeHtml(timer.sub)}</div>
          <div class="quick-time-row">
            <button type="button" class="qbtn minus" data-action="adjust" data-delta="${-3600000}">-1h</button>
            <button type="button" class="qbtn plus" data-action="adjust" data-delta="${3600000}">+1h</button>
            <button type="button" class="qbtn plus" data-action="adjust" data-delta="${21600000}">+6h</button>
            <button type="button" class="qbtn plus" data-action="adjust" data-delta="${86400000}">+1d</button>
            <button type="button" class="qbtn" data-action="modal">⚙ Custom Time</button>
          </div>
        </div>

        <div class="lic-actions">
          <button type="button" class="abtn ${lic.paused ? "ok" : "warn"}" data-action="pause">
            ${lic.paused ? "▶ Resume" : "⏸ Pause"}
          </button>
          <button type="button" class="abtn ${lic.revoked ? "ok" : "danger"}" data-action="revoke">
            ${lic.revoked ? "Enable" : "Revoke"}
          </button>
          <button type="button" class="abtn" data-action="reset-dev" title="Unbind device lock">Reset Device</button>
          <button type="button" class="abtn danger" data-action="delete">Delete</button>
        </div>
      </div>`;
    })
    .join("");
}

function tickCountdowns() {
  let needsStatRefresh = false;
  for (const lic of state.licenses) {
    const card = licenseList.querySelector(`.lic-card[data-id="${CSS.escape(lic.id)}"]`);
    if (!card) continue;
    const live = liveStatus(lic);
    const timer = getTimerDisplay(lic);
    const cdEl = card.querySelector('[data-role="countdown"]');
    const subEl = card.querySelector('[data-role="sub"]');
    const badgeEl = card.querySelector('[data-role="badge"]');
    if (cdEl) {
      cdEl.textContent = timer.main;
      cdEl.style.color = timer.color;
    }
    if (subEl) subEl.textContent = timer.sub;
    if (badgeEl && badgeEl.textContent !== live.state) {
      badgeEl.textContent = live.state;
      badgeEl.className = `badge ${live.state}`;
      card.className = `lic-card state-${live.state}`;
      needsStatRefresh = true;
    }
  }
  if (needsStatRefresh) renderStats();
}

async function loadDashboard() {
  const data = await api("/api/admin/licenses");
  state.clockOffsetMs = (data.serverNow || Date.now()) - Date.now();
  state.licenses = data.licenses || [];
  state.logs = data.logs || [];
  renderStats();
  renderLogs();
  renderLicenses();
}

// Login
loginForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  loginError.classList.add("hidden");
  try {
    await api("/api/admin/login", {
      method: "POST",
      body: JSON.stringify({ password: loginPassword.value })
    });
    loginPassword.value = "";
    showApp();
    await loadDashboard();
  } catch (err) {
    loginError.textContent = err.message;
    loginError.classList.remove("hidden");
  }
});

logoutBtn.addEventListener("click", async () => {
  await api("/api/admin/logout", { method: "POST" }).catch(() => {});
  showLogin();
});

refreshBtn.addEventListener("click", () => {
  loadDashboard().then(() => showToast("Refreshed from server")).catch((e) => showToast(e.message));
});

copyServerUrlBtn.addEventListener("click", async () => {
  await navigator.clipboard.writeText(window.location.origin);
  showToast(`Copied: ${window.location.origin}`);
});

// Presets
presetRow.addEventListener("click", (e) => {
  const btn = e.target.closest(".preset-btn");
  if (!btn) return;
  presetRow.querySelectorAll(".preset-btn").forEach((b) => b.classList.remove("active"));
  btn.classList.add("active");
  createDays.value = btn.dataset.d;
  createHours.value = btn.dataset.h;
  createMinutes.value = btn.dataset.m;
});

createCount.addEventListener("input", () => {
  const count = parseInt(createCount.value, 10) || 1;
  customKeyField.classList.toggle("hidden", count > 1);
});

// Create License
createForm.addEventListener("submit", async (e) => {
  e.preventDefault();
  try {
    const payload = {
      days: Number(createDays.value) || 0,
      hours: Number(createHours.value) || 0,
      minutes: Number(createMinutes.value) || 0,
      activationMode: createMode.value,
      maxDevices: Number(createMaxDevices.value),
      label: createLabel.value.trim(),
      count: Number(createCount.value) || 1,
      customKey: createCustomKey.value.trim()
    };
    const res = await api("/api/admin/licenses", {
      method: "POST",
      body: JSON.stringify(payload)
    });

    createdBanner.innerHTML = `
      <div><strong>Created ${res.created.length} key(s):</strong></div>
      ${res.created
        .map(
          (k) => `
          <div class="created-key-row">
            <span>${escapeHtml(k.key)}</span>
            <button type="button" class="qbtn" data-copy-created="${escapeHtml(k.key)}">Copy</button>
          </div>`
        )
        .join("")}
    `;
    createdBanner.classList.remove("hidden");
    createCustomKey.value = "";
    showToast(`Created ${res.created.length} key(s)`);
    await loadDashboard();
  } catch (err) {
    showToast(err.message);
  }
});

createdBanner.addEventListener("click", async (e) => {
  const btn = e.target.closest("[data-copy-created]");
  if (!btn) return;
  await navigator.clipboard.writeText(btn.dataset.copyCreated);
  showToast(`Copied ${btn.dataset.copyCreated}`);
});

// Filters & search
filterTabs.addEventListener("click", (e) => {
  const btn = e.target.closest(".tab-btn");
  if (!btn) return;
  filterTabs.querySelectorAll(".tab-btn").forEach((b) => b.classList.remove("active"));
  btn.classList.add("active");
  state.filter = btn.dataset.filter;
  renderLicenses();
});

searchInput.addEventListener("input", () => {
  state.search = searchInput.value;
  renderLicenses();
});

// Card Actions
licenseList.addEventListener("click", async (e) => {
  const btn = e.target.closest("button");
  if (!btn) return;
  const card = btn.closest(".lic-card");
  if (!card) return;
  const id = card.dataset.id;
  const action = btn.dataset.action;

  try {
    if (action === "copy") {
      await navigator.clipboard.writeText(btn.dataset.key);
      showToast(`Copied ${btn.dataset.key}`);
      return;
    }
    if (action === "adjust") {
      const deltaMs = Number(btn.dataset.delta);
      await api(`/api/admin/licenses/${id}/adjust`, {
        method: "POST",
        body: JSON.stringify({ deltaMs })
      });
      showToast("Time updated");
      await loadDashboard();
      return;
    }
    if (action === "pause") {
      await api(`/api/admin/licenses/${id}/pause`, { method: "POST", body: "{}" });
      await loadDashboard();
      return;
    }
    if (action === "revoke") {
      await api(`/api/admin/licenses/${id}/revoke`, { method: "POST", body: "{}" });
      await loadDashboard();
      return;
    }
    if (action === "reset-dev") {
      await api(`/api/admin/licenses/${id}/reset-devices`, { method: "POST", body: "{}" });
      showToast("Device lock reset");
      await loadDashboard();
      return;
    }
    if (action === "delete") {
      if (!confirm("Delete this license key permanently?")) return;
      await api(`/api/admin/licenses/${id}`, { method: "DELETE" });
      showToast("License deleted");
      await loadDashboard();
      return;
    }
    if (action === "modal") {
      openTimeModal(id);
    }
  } catch (err) {
    showToast(err.message);
  }
});

// Modal logic
function openTimeModal(id) {
  const lic = state.licenses.find((l) => l.id === id);
  if (!lic) return;
  state.activeModalId = id;
  modalKeyText.textContent = lic.key;
  document.getElementById("editLabelInput").value = lic.label || "";
  document.getElementById("editMaxDevicesInput").value = lic.maxDevices ?? 1;

  const baseTs = lic.expiresAt && lic.expiresAt > serverNow() ? lic.expiresAt : serverNow() + 86400000;
  const local = new Date(baseTs - new Date().getTimezoneOffset() * 60000).toISOString().slice(0, 16);
  document.getElementById("setDatetimeInput").value = local;

  timeModal.classList.remove("hidden");
}

function closeTimeModal() {
  state.activeModalId = null;
  timeModal.classList.add("hidden");
}

closeModalBtn.addEventListener("click", closeTimeModal);
timeModal.addEventListener("click", (e) => {
  if (e.target === timeModal) closeTimeModal();
});

document.querySelector(".modal-tabs").addEventListener("click", (e) => {
  const tab = e.target.closest(".modal-tab");
  if (!tab) return;
  document.querySelectorAll(".modal-tab").forEach((t) => t.classList.remove("active"));
  tab.classList.add("active");
  const mode = tab.dataset.mode;
  document.getElementById("modeAdjust").classList.toggle("hidden", mode !== "adjust");
  document.getElementById("modeExact").classList.toggle("hidden", mode !== "exact");
  document.getElementById("modeDatetime").classList.toggle("hidden", mode !== "datetime");
});

function readModalMs(dId, hId, mId) {
  const d = Math.max(0, Number(document.getElementById(dId).value) || 0);
  const h = Math.max(0, Number(document.getElementById(hId).value) || 0);
  const m = Math.max(0, Number(document.getElementById(mId).value) || 0);
  return ((d * 24 + h) * 60 + m) * 60 * 1000;
}

async function runModalAction(fn) {
  try {
    await fn();
  } catch (err) {
    showToast(err.message);
  }
}

document.getElementById("applyAddBtn").addEventListener("click", () =>
  runModalAction(async () => {
    if (!state.activeModalId) return;
    const ms = readModalMs("adjDays", "adjHours", "adjMinutes");
    if (ms <= 0) return showToast("Enter a positive duration");
    await api(`/api/admin/licenses/${state.activeModalId}/adjust`, {
      method: "POST",
      body: JSON.stringify({ deltaMs: ms })
    });
    showToast("Time added");
    closeTimeModal();
    await loadDashboard();
  })
);

document.getElementById("applySubBtn").addEventListener("click", () =>
  runModalAction(async () => {
    if (!state.activeModalId) return;
    const ms = readModalMs("adjDays", "adjHours", "adjMinutes");
    if (ms <= 0) return showToast("Enter a positive duration");
    await api(`/api/admin/licenses/${state.activeModalId}/adjust`, {
      method: "POST",
      body: JSON.stringify({ deltaMs: -ms })
    });
    showToast("Time subtracted");
    closeTimeModal();
    await loadDashboard();
  })
);

document.getElementById("applySetBtn").addEventListener("click", () =>
  runModalAction(async () => {
    if (!state.activeModalId) return;
    const ms = readModalMs("setDays", "setHours", "setMinutes");
    await api(`/api/admin/licenses/${state.activeModalId}/adjust`, {
      method: "POST",
      body: JSON.stringify({ setRemainingMs: ms })
    });
    showToast("Exact active time updated");
    closeTimeModal();
    await loadDashboard();
  })
);

document.getElementById("applyDatetimeBtn").addEventListener("click", () =>
  runModalAction(async () => {
    if (!state.activeModalId) return;
    const val = document.getElementById("setDatetimeInput").value;
    const ts = new Date(val).getTime();
    if (!val || Number.isNaN(ts)) return showToast("Pick a valid date & time");
    await api(`/api/admin/licenses/${state.activeModalId}/adjust`, {
      method: "POST",
      body: JSON.stringify({ expiresAt: ts })
    });
    showToast("Expiry date/time updated");
    closeTimeModal();
    await loadDashboard();
  })
);

document.getElementById("saveMetaBtn").addEventListener("click", () =>
  runModalAction(async () => {
    if (!state.activeModalId) return;
    await api(`/api/admin/licenses/${state.activeModalId}`, {
      method: "PATCH",
      body: JSON.stringify({
        label: document.getElementById("editLabelInput").value.trim(),
        maxDevices: Number(document.getElementById("editMaxDevicesInput").value)
      })
    });
    showToast("Saved note & device limit");
    closeTimeModal();
    await loadDashboard();
  })
);

// Boot
(async function init() {
  try {
    await api("/api/admin/me");
    showApp();
    await loadDashboard();
  } catch {
    showLogin();
  }
  setInterval(tickCountdowns, 1000);
  setInterval(() => {
    if (!appView.classList.contains("hidden")) {
      loadDashboard().catch(() => {});
    }
  }, 15000);
})();
