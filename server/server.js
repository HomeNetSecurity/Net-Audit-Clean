const express = require("express");
const cors = require("cors");
const os = require("os");
const { execFile } = require("child_process");

const app = express();
const PORT = process.env.PORT || 3001;
const DEFAULT_SCAN_TIMEOUT_MS = 30000;

app.use(cors());
app.use(express.json());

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

function getLocalScanTarget() {
  if (process.env.SCAN_TARGET) {
    return process.env.SCAN_TARGET;
  }

  for (const addresses of Object.values(os.networkInterfaces())) {
    const address = addresses.find((entry) => entry.family === "IPv4" && !entry.internal);

    if (address) {
      const network = ipv4ToNumber(address.address) & ipv4ToNumber(address.netmask);
      return `${numberToIpv4(network)}/${netmaskToPrefix(address.netmask)}`;
    }
  }

  throw new Error("No active IPv4 network interface found");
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
        status
      };
    })
    .filter(Boolean);
}

function runNmapScan(target) {
  return new Promise((resolve, reject) => {
    execFile("nmap", ["-sn", "-oG", "-", target], { timeout: DEFAULT_SCAN_TIMEOUT_MS }, (error, stdout, stderr) => {
      if (error) {
        error.message = stderr ? `${error.message}: ${stderr.trim()}` : error.message;
        reject(error);
        return;
      }

      resolve(parseNmapOutput(stdout));
    });
  });
}

app.get("/scan", async (req, res) => {
  try {
    const target = getLocalScanTarget();
    const devices = await runNmapScan(target);

    res.json({ target, devices });
  } catch (error) {
    res.status(500).json({
      error: "Network scan failed",
      details: error.message
    });
  }
});

app.use((req, res) => {
  res.status(404).json({ error: "Route not found" });
});

if (require.main === module) {
  app.listen(PORT, () => {
    console.log(`Backend running on http://localhost:${PORT}`);
  });
}

module.exports = app;
