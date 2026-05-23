const API_URL = "http://localhost:3001/scan";

const devicesList = document.querySelector("#devices");
const statusMessage = document.querySelector("#status");
const refreshButton = document.querySelector("#refresh-button");

function setStatus(message, isError = false) {
  statusMessage.textContent = message;
  statusMessage.classList.toggle("error", isError);
}

function renderDevices(devices) {
  devicesList.innerHTML = "";

  if (!devices.length) {
    setStatus("No devices found.");
    return;
  }

  setStatus(`${devices.length} device${devices.length === 1 ? "" : "s"} found.`);

  for (const device of devices) {
    const item = document.createElement("li");
    item.className = "device";

    const ip = document.createElement("span");
    ip.className = "device-ip";
    ip.textContent = device.ip || "Unknown IP";

    const name = document.createElement("span");
    name.className = "device-hostname";
    name.textContent = device.hostname || "Unknown host";

    const details = document.createElement("span");
    details.className = "device-details";
    details.append(ip, name);

    const status = document.createElement("span");
    status.className = `device-status ${String(device.status || "").toLowerCase()}`;
    status.textContent = device.status || "Unknown";

    item.append(details, status);
    devicesList.appendChild(item);
  }
}

async function loadDevices() {
  refreshButton.disabled = true;
  setStatus("Loading devices...");
  devicesList.innerHTML = "";

  try {
    const response = await fetch(API_URL);

    if (!response.ok) {
      throw new Error(`Scan request failed with status ${response.status}`);
    }

    const data = await response.json();
    renderDevices(Array.isArray(data.devices) ? data.devices : []);
  } catch (error) {
    setStatus("Could not load devices. Make sure the backend is running on port 3001.", true);
  } finally {
    refreshButton.disabled = false;
  }
}

refreshButton.addEventListener("click", loadDevices);
loadDevices();
