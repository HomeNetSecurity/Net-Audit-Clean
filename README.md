# Net-Audit-Clean

A small local network audit app with a static frontend and an Express backend.

## Features

- Scans the local IPv4 network with `nmap`
- Returns discovered devices from the `/scan` API endpoint
- Displays device IP addresses, hostnames, and status in the browser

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

Open the frontend:

```text
client/index.html
```

By default the backend scans the detected local IPv4 subnet. Override it with `SCAN_TARGET`:

```bash
SCAN_TARGET=192.168.1.0/24 npm start
```
