# Net-Audit-Clean

A small local network audit app with a static frontend and an Express backend.

## Features

- Authenticated scanner dashboard
- Live device list with auto-refresh polling
- Admin panel for scan target overrides
- Local IPv4 subnet detection
- Aggressive discovery-only `nmap` scan mode with non-root fallback
- Docker/Render deployment files

## Requirements

- Node.js
- npm
- nmap

## Run

Install server dependencies:

```bash
cd server
npm install
```

Start the backend:

```bash
npm start
```

Open the dashboard:

```text
http://127.0.0.1:3001
```

Development login defaults to `admin` / `admin`. Set real credentials before exposing this app.

By default the backend scans the detected local IPv4 subnet. Override it with `SCAN_TARGET`:

```bash
SCAN_TARGET=192.168.1.0/24 npm start
```

Useful environment variables:

```bash
ADMIN_USERNAME=admin
ADMIN_PASSWORD=change-this
SESSION_SECRET=use-a-long-random-string
HOST=127.0.0.1
PORT=3001
SCAN_TARGET=192.168.1.0/24
SCAN_TIMEOUT_MS=30000
```

## API

- `POST /api/login`
- `GET /api/me`
- `GET /api/scan`
- `POST /api/scan`
- `GET /api/admin/config`
- `PUT /api/admin/config`

## Nmap Mode

The server first attempts:

```bash
nmap -T4 -sn -PE -PS22,80,443 -PA -oG - <target>
```

If Node is not running with privileges required for ICMP echo probes, it retries without `-PE`:

```bash
nmap -T4 -sn -PS22,80,443 -PA -oG - <target>
```

This stays discovery-only and does not run service detection or NSE scripts.

## Deploy

Cloud hosting cannot scan your home LAN unless the scanner process runs inside that LAN. Use one of these models:

- Local/VPS scanner dashboard: run this app on the machine or VPS connected to the network you want to scan.
- Cloud dashboard plus local agent: future architecture for scanning a LAN while viewing results in the cloud.

### Render

This repo includes `Dockerfile` and `render.yaml`. On Render, create a Blueprint or Docker web service and set:

```text
ADMIN_PASSWORD=<strong-password>
SESSION_SECRET=<long-random-secret>
HOST=0.0.0.0
```

Render can scan only the container's reachable network, not your home LAN.

### VPS

On a VPS or LAN host:

```bash
docker build -t net-audit-clean .
docker run --rm -p 3001:3001 \
  -e HOST=0.0.0.0 \
  -e ADMIN_USERNAME=admin \
  -e ADMIN_PASSWORD='change-this' \
  -e SESSION_SECRET='use-a-long-random-string' \
  net-audit-clean
```

For local-only development, keep `HOST=127.0.0.1`.
