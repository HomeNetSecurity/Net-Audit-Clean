const TOKEN_KEY = "netAuditToken";
const POLL_MS = 5000;

const loginView = document.querySelector("#login-view");
const dashboardView = document.querySelector("#dashboard-view");
const loginForm = document.querySelector("#login-form");
const loginError = document.querySelector("#login-error");
const logoutButton = document.querySelector("#logout-button");
const scanButton = document.querySelector("#scan-button");
const autoRefresh = document.querySelector("#auto-refresh");
const devicesTable = document.querySelector("#devices");
const statusMessage = document.querySelector("#status");
const deviceCount = document.querySelector("#device-count");
const scanState = document.querySelector("#scan-state");
const scanTarget = document.querySelector("#scan-target");
const lastScan = document.querySelector("#last-scan");
const navTabs = document.querySelectorAll(".nav-tab");
const configForm = document.querySelector("#config-form");
const targetOverride = document.querySelector("#target-override");
const configMessage = document.querySelector("#config-message");

let pollTimer = null;

function getToken() {
  return localStorage.getItem(TOKEN_KEY);
}

function setToken(token) {
  localStorage.setItem(TOKEN_KEY, token);
}

function clearToken() {
  localStorage.removeItem(TOKEN_KEY);
}

async function api(path, options = {}) {
  const response = await fetch(path, {
    ...options,
    headers: {
      "Content-Type": "application/json",
      ...(getToken() ? { Authorization: `Bearer ${getToken()}` } : {}),
      ...(options.headers || {})
    }
  });

  const data = await response.json().catch(() => ({}));

  if (!response.ok) {
    throw new Error(data.error || data.details || `Request failed with ${response.status}`);
  }

  return data;
}

function showLogin(message = "") {
  dashboardView.classList.add("hidden");
  loginView.classList.remove("hidden");
  loginError.textContent = message;
  stopPolling();
}

function showDashboard() {
  loginView.classList.add("hidden");
  dashboardView.classList.remove("hidden");
  startPolling();
}

function setStatus(message, isError = false) {
  statusMessage.textContent = message;
  statusMessage.classList.toggle("error", isError);
}

function formatDate(value) {
  if (!value) {
    return "Never";
  }

  return new Intl.DateTimeFormat(undefined, {
    hour: "numeric",
    minute: "2-digit",
    second: "2-digit",
    month: "short",
    day: "numeric"
  }).format(new Date(value));
}

function renderDevices(devices) {
  devicesTable.innerHTML = "";

  if (!devices.length) {
    const row = document.createElement("tr");
    const cell = document.createElement("td");
    cell.colSpan = 4;
    cell.className = "empty-row";
    cell.textContent = "No devices found yet.";
    row.append(cell);
    devicesTable.append(row);
    return;
  }

  for (const device of devices) {
    const row = document.createElement("tr");

    const ip = document.createElement("td");
    ip.className = "mono";
    ip.textContent = device.ip || "Unknown";

    const hostname = document.createElement("td");
    hostname.textContent = device.hostname || "Unknown host";

    const status = document.createElement("td");
    const badge = document.createElement("span");
    badge.className = "badge";
    badge.textContent = device.status || "Unknown";
    status.append(badge);

    const seen = document.createElement("td");
    seen.textContent = formatDate(device.lastSeenAt);

    row.append(ip, hostname, status, seen);
    devicesTable.append(row);
  }
}

function renderScanState(payload) {
  const devices = payload.lastScan?.devices || [];

  deviceCount.textContent = String(payload.lastScan?.deviceCount || devices.length);
  scanState.textContent = payload.isScanning ? "Scanning" : "Idle";
  scanTarget.textContent = payload.target || payload.lastScan?.target || "Auto";
  lastScan.textContent = formatDate(payload.lastScan?.scannedAt);
  scanButton.disabled = payload.isScanning;

  if (payload.isScanning) {
    setStatus(`Scan running since ${formatDate(payload.scanStartedAt)}...`);
  } else if (payload.scanError) {
    setStatus(payload.scanError, true);
  } else if (payload.lastScan) {
    setStatus(`${devices.length} device${devices.length === 1 ? "" : "s"} found.`);
  }

  renderDevices(devices);
}

async function refreshScanState() {
  try {
    renderScanState(await api("/api/scan"));
  } catch (error) {
    if (error.message === "Authentication required") {
      clearToken();
      showLogin("Session expired. Sign in again.");
      return;
    }

    setStatus(error.message, true);
  }
}

async function runScan() {
  scanButton.disabled = true;
  setStatus("Starting scan...");

  try {
    renderScanState(await api("/api/scan", { method: "POST" }));
  } catch (error) {
    setStatus(error.message, true);
  } finally {
    scanButton.disabled = false;
  }
}

function startPolling() {
  stopPolling();
  refreshScanState();
  pollTimer = window.setInterval(() => {
    if (autoRefresh.checked) {
      refreshScanState();
    }
  }, POLL_MS);
}

function stopPolling() {
  if (pollTimer) {
    window.clearInterval(pollTimer);
    pollTimer = null;
  }
}

async function loadAdminConfig() {
  try {
    const config = await api("/api/admin/config");
    targetOverride.value = config.targetOverride || "";
    configMessage.textContent = config.targetOverride
      ? `Scanning ${config.targetOverride}`
      : `Auto-detected target: ${config.detectedTarget}`;
  } catch (error) {
    configMessage.textContent = error.message;
    configMessage.classList.add("error");
  }
}

loginForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  loginError.textContent = "";

  const username = document.querySelector("#username").value;
  const password = document.querySelector("#password").value;

  try {
    const result = await api("/api/login", {
      method: "POST",
      body: JSON.stringify({ username, password })
    });
    setToken(result.token);
    showDashboard();
    loadAdminConfig();
  } catch (error) {
    loginError.textContent = error.message;
  }
});

logoutButton.addEventListener("click", () => {
  clearToken();
  showLogin();
});

scanButton.addEventListener("click", runScan);

configForm.addEventListener("submit", async (event) => {
  event.preventDefault();
  configMessage.classList.remove("error");
  configMessage.textContent = "Saving...";

  try {
    const result = await api("/api/admin/config", {
      method: "PUT",
      body: JSON.stringify({ targetOverride: targetOverride.value })
    });
    configMessage.textContent = `Active target: ${result.activeTarget}`;
    refreshScanState();
  } catch (error) {
    configMessage.textContent = error.message;
    configMessage.classList.add("error");
  }
});

navTabs.forEach((tab) => {
  tab.addEventListener("click", () => {
    navTabs.forEach((item) => item.classList.remove("active"));
    document.querySelectorAll(".view-panel").forEach((panel) => panel.classList.add("hidden"));
    tab.classList.add("active");
    document.querySelector(`#${tab.dataset.view}`).classList.remove("hidden");

    if (tab.dataset.view === "admin-panel") {
      loadAdminConfig();
    }
  });
});

if (getToken()) {
  showDashboard();
  loadAdminConfig();
} else {
  showLogin();
}
