const express = require("express");
const cors = require("cors");
const crypto = require("crypto");
const os = require("os");
const path = require("path");
const { execFile } = require("child_process");

const app = express();
const PORT = process.env.PORT || 3001;
const HOST = process.env.HOST || "127.0.0.1";
const SESSION_SECRET = process.env.SESSION_SECRET || crypto.randomBytes(32).toString("hex");
const ADMIN_USERNAME = process.env.ADMIN_USERNAME || "admin";
const ADMIN_PASSWORD = process.env.ADMIN_PASSWORD || "admin";
const DEFAULT_SCAN_TIMEOUT_MS = Number(process.env.SCAN_TIMEOUT_MS || 30000);
const TOKEN_TTL_MS = Number(process.env.TOKEN_TTL_MS || 12 * 60 * 60 * 1000);
const LOGIN_WINDOW_MS = 15 * 60 * 1000;
const MAX_LOGIN_ATTEMPTS = 10;
const NMAP_DISCOVERY_ARGS = ["-T4", "-sn", "-PE", "-PS22,80,443", "-PA", "-oG", "-"];
const NMAP_UNPRIVILEGED_DISCOVERY_ARGS = ["-T4", "-sn", "-PS22,80,443", "-PA", "-oG", "-"];

const state = {
  targetOverride: process.env.SCAN_TARGET || "",
  lastScan: null,
  isScanning: false,
  scanStartedAt: null,
  scanError: null
};
const loginAttempts = new Map();

app.use(cors());
app.use(express.json());
app.use(express.static(path.join(__dirname, "../client")));

function base64Url(input) {
  return Buffer.from(input).toString("base64url");
}

function signPayload(payload) {
  return crypto.createHmac("sha256", SESSION_SECRET).update(payload).digest("base64url");
}

function createToken(username) {
  const payload = base64Url(JSON.stringify({ username, expiresAt: Date.now() + TOKEN_TTL_MS }));
  return `${payload}.${signPayload(payload)}`;
}

function verifyToken(token) {
  if (!token || !token.includes(".")) {
    return null;
  }

  const [payload, signature] = token.split(".");
  const expectedSignature = signPayload(payload);
  const signatureBuffer = Buffer.from(signature);
  const expectedSignatureBuffer = Buffer.from(expectedSignature);

  if (
    signatureBuffer.length !== expectedSignatureBuffer.length ||
    !crypto.timingSafeEqual(signatureBuffer, expectedSignatureBuffer)
  ) {
    return null;
  }

  let session;

  try {
    session = JSON.parse(Buffer.from(payload, "base64url").toString("utf8"));
  } catch (error) {
    return null;
  }

  if (!session.expiresAt || session.expiresAt < Date.now()) {
    return null;
  }

  return session;
}

function requireAuth(req, res, next) {
  const header = req.get("authorization") || "";
  const token = header.startsWith("Bearer ") ? header.slice(7) : "";
  const session = verifyToken(token);

  if (!session) {
    res.status(401).json({ error: "Authentication required" });
    return;
  }

  req.user = session;
  next();
}

function getClientIp(req) {
  return req.ip || req.socket.remoteAddress || "unknown";
}

function isLoginRateLimited(ip) {
  const now = Date.now();
  const attempts = loginAttempts.get(ip) || [];
  const recentAttempts = attempts.filter((timestamp) => now - timestamp < LOGIN_WINDOW_MS);
  loginAttempts.set(ip, recentAttempts);
  return recentAttempts.length >= MAX_LOGIN_ATTEMPTS;
}

function recordFailedLogin(ip) {
  const attempts = loginAttempts.get(ip) || [];
  attempts.push(Date.now());
  loginAttempts.set(ip, attempts);
}

function clearFailedLogins(ip) {
  loginAttempts.delete(ip);
}

function ipv4ToNumber(ip) {
  return ip.split(".").reduce((total, octet) => (total << 8) + Number(octet), 0) >>> 0;
}

function numberToIpv4(number) {
  return [24, 16, 8, 0].map((shift) => (number >>> shift) & 255).join(".");
}

function netmaskToPrefix(netmask) {
  return netmask
    .split(".")
    .map((octet) => Number(octet).toString(2).padStart(8, "0"))
    .join("")
    .replace(/0+$/, "").length;
}

function getDetectedScanTarget() {
  for (const addresses of Object.values(os.networkInterfaces())) {
    const address = addresses.find((entry) => entry.family === "IPv4" && !entry.internal);

    if (address) {
      const network = ipv4ToNumber(address.address) & ipv4ToNumber(address.netmask);
      return `${numberToIpv4(network)}/${netmaskToPrefix(address.netmask)}`;
    }
  }

  throw new Error("No active IPv4 network interface found");
}

function getScanTarget() {
  return state.targetOverride || getDetectedScanTarget();
}

function isAllowedTarget(target) {
  return /^(\d{1,3}\.){3}\d{1,3}(\/([1-9]|[12]\d|3[0-2]))?$/.test(target);
}

function parseNmapOutput(output) {
  return output
    .split("\n")
    .filter((line) => line.startsWith("Host:") && line.includes("Status: Up"))
    .map((line) => {
      const match = line.match(/^Host:\s+(\S+)\s+\((.*?)\)\s+Status:\s+(\S+)/);

      if (!match) {
        return null;
      }

      const [, ip, hostname, status] = match;

      return {
        ip,
        hostname: hostname || null,
        status,
        lastSeenAt: new Date().toISOString()
      };
    })
    .filter(Boolean)
    .sort((left, right) => ipv4ToNumber(left.ip) - ipv4ToNumber(right.ip));
}

function execNmap(args, target) {
  return new Promise((resolve, reject) => {
    execFile(
      "nmap",
      [...args, target],
      { timeout: DEFAULT_SCAN_TIMEOUT_MS },
      (error, stdout, stderr) => {
        const devices = parseNmapOutput(stdout);

        if (error && devices.length > 0) {
          resolve(devices);
          return;
        }

        if (error) {
          error.message = stderr ? `${error.message}: ${stderr.trim()}` : error.message;
          reject(error);
          return;
        }

        resolve(devices);
      }
    );
  });
}

async function runNmapScan(target) {
  try {
    return await execNmap(NMAP_DISCOVERY_ARGS, target);
  } catch (error) {
    if (error.message.includes("not root")) {
      return execNmap(NMAP_UNPRIVILEGED_DISCOVERY_ARGS, target);
    }

    throw error;
  }
}

async function startScan() {
  if (state.isScanning) {
    return state.lastScan;
  }

  const target = getScanTarget();

  if (!isAllowedTarget(target)) {
    throw new Error("Scan target must be an IPv4 address or CIDR range");
  }

  state.isScanning = true;
  state.scanStartedAt = new Date().toISOString();
  state.scanError = null;

  try {
    const devices = await runNmapScan(target);
    state.lastScan = {
      target,
      devices,
      deviceCount: devices.length,
      scannedAt: new Date().toISOString()
    };
    return state.lastScan;
  } catch (error) {
    state.scanError = error.message;
    throw error;
  } finally {
    state.isScanning = false;
    state.scanStartedAt = null;
  }
}

function getStatusPayload() {
  return {
    isScanning: state.isScanning,
    scanStartedAt: state.scanStartedAt,
    scanError: state.scanError,
    target: state.lastScan?.target || state.targetOverride || null,
    lastScan: state.lastScan
  };
}

app.get("/api/health", (req, res) => {
  res.json({ ok: true });
});

app.post("/api/login", (req, res) => {
  const clientIp = getClientIp(req);

  if (isLoginRateLimited(clientIp)) {
    res.status(429).json({ error: "Too many login attempts. Try again later." });
    return;
  }

  const { username, password } = req.body || {};

  if (username !== ADMIN_USERNAME || password !== ADMIN_PASSWORD) {
    recordFailedLogin(clientIp);
    res.status(401).json({ error: "Invalid username or password" });
    return;
  }

  clearFailedLogins(clientIp);
  res.json({
    token: createToken(username),
    user: { username }
  });
});

app.get("/api/me", requireAuth, (req, res) => {
  res.json({ user: { username: req.user.username } });
});

app.get("/api/scan", requireAuth, (req, res) => {
  res.json(getStatusPayload());
});

app.post("/api/scan", requireAuth, async (req, res) => {
  try {
    await startScan();
    res.json(getStatusPayload());
  } catch (error) {
    res.status(500).json({
      ...getStatusPayload(),
      error: "Network scan failed",
      details: error.message
    });
  }
});

app.get("/api/admin/config", requireAuth, (req, res) => {
  res.json({
    username: ADMIN_USERNAME,
    targetOverride: state.targetOverride,
    detectedTarget: state.targetOverride ? null : getDetectedScanTarget(),
    scanTimeoutMs: DEFAULT_SCAN_TIMEOUT_MS
  });
});

app.put("/api/admin/config", requireAuth, (req, res) => {
  const targetOverride = String(req.body?.targetOverride || "").trim();

  if (targetOverride && !isAllowedTarget(targetOverride)) {
    res.status(400).json({ error: "Target must be an IPv4 address or CIDR range" });
    return;
  }

  state.targetOverride = targetOverride;
  res.json({
    targetOverride: state.targetOverride,
    activeTarget: getScanTarget()
  });
});

app.get("/scan", requireAuth, (req, res) => {
  res.json(state.lastScan || { target: null, devices: [] });
});

app.use((req, res) => {
  res.sendFile(path.join(__dirname, "../client/index.html"));
});

app.use((error, req, res, next) => {
  res.status(500).json({ error: "Server error", details: error.message });
});

if (require.main === module) {
  if (process.env.NODE_ENV === "production" && !process.env.ADMIN_PASSWORD) {
    throw new Error("ADMIN_PASSWORD must be set in production");
  }

  if (process.env.NODE_ENV !== "production" && !process.env.ADMIN_PASSWORD) {
    console.warn("ADMIN_PASSWORD is not set. Development login is admin/admin.");
  }

  app.listen(PORT, HOST, () => {
    console.log(`Network scanner dashboard running on http://${HOST}:${PORT}`);
  });
}

module.exports = app;
