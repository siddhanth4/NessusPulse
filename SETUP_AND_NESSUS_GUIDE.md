# NessusPulse — Setup & Nessus Data Extraction Guide

This guide walks you step-by-step through:
1. Setting up and running **NessusPulse** locally (Windows, Linux, or macOS).
2. Configuring environment variables (`.env`) for local or AI-enabled remediation.
3. Fetching **real** scan data (with exact descriptions, CVSS vectors, CVEs, and plugin outputs) from **Nessus Essentials (free tier)** on **Kali Linux inside VMware Pro** using:
   - **Method 1:** Browser DevTools Extractor (`extract_nessus.js`) — *easiest, zero setup*
   - **Method 2:** Python Live Watcher (`nessus_bridge.py`) — *automatic real-time syncing*
   - **Method 3:** Direct Exported File Upload (`.json`, `.nessus`, `.xml`, `.csv`)
4. Verifying the live pipeline and troubleshooting common issues.

> Looking for a complete explanation of every dashboard feature, route, and API endpoint? See **[README.md](./README.md)**.

---

## Table of Contents

1. [Prerequisites](#prerequisites)
2. [Part 1: Local Project Setup](#part-1-local-project-setup)
   - [1. Clone & Install Dependencies](#1-clone--install-dependencies)
   - [2. Configure `.env`](#2-configure-env)
   - [3. Run the Application](#3-run-the-application)
   - [4. Available npm Scripts](#4-available-npm-scripts)
3. [Part 2: VMware Networking Setup (Kali ↔ Windows)](#part-2-vmware-networking-setup-kali--windows)
4. [Part 3: Fetching Real Scan Data from Nessus Essentials](#part-3-fetching-real-scan-data-from-nessus-essentials)
   - [Method 1: Browser DevTools Extractor (`extract_nessus.js`)](#method-1-browser-devtools-extractor-extract_nessusjs)
   - [Method 2: Python Live Watcher (`nessus_bridge.py`)](#method-2-python-live-watcher-nessus_bridgepy)
   - [Method 3: Direct File Upload](#method-3-direct-file-upload)
5. [Testing the Live Pipeline (`Send Live Test Event`)](#testing-the-live-pipeline-send-live-test-event)
6. [Working With Multiple Scan Files](#working-with-multiple-scan-files)
7. [Troubleshooting](#troubleshooting)

---

## Prerequisites

- **Node.js `>= 20`** (recommended: **Node.js 22 LTS**) and **npm**
- **VMware Workstation Pro / Player** running **Kali Linux**
- **Nessus Essentials (free tier)** installed and running inside Kali Linux at `https://127.0.0.1:8834` (or `https://localhost:8834`)
- **Python 3** inside Kali Linux *(only required for Method 2 — uses Python standard library only, no `pip install` needed!)*
- *(Optional)* A **Gemini API key** if you want to use the **AI Remediation** toggle in Patch Studio. Without a key, everything still runs locally via **Built-In (Instant)** mode.

---

## Part 1: Local Project Setup

### 1. Clone & Install Dependencies

```bash
git clone <YOUR_GITHUB_REPO_URL>
cd <YOUR_REPO_FOLDER>
npm install
```

Verify your Node.js version:

```bash
node -v
# Expected: v20.x or v22.x
```

### 2. Configure `.env`

Copy `.env.example` to `.env` in the project root:

**Linux / macOS:**
```bash
cp .env.example .env
```

**Windows (PowerShell):**
```powershell
Copy-Item .env.example .env
```

Open `.env` and adjust values if needed:

```env
# Server port (default: 3000)
PORT=3000

# Runtime mode: development | production
NODE_ENV=development

# Base URL where the app is reachable locally
APP_URL=http://localhost:3000

# Optional bearer token for the Kali Linux bridge collector (POST /api/ingest).
# Leave empty to automatically generate a fresh random token in memory on server start.
INGEST_TOKEN=

# Optional Gemini API key used ONLY when "AI Remediation" mode is selected in Patch Studio.
# Leave empty to run completely locally using the Built-In remediation engine.
GEMINI_API_KEY=

# Optional: set to true to disable Vite file watching and HMR
DISABLE_HMR=false
```

| Variable | Required? | Purpose |
| --- | --- | --- |
| `PORT` | No (default `3000`) | HTTP port Express listens on (`0.0.0.0`). |
| `NODE_ENV` | No (default `development`) | `development` mounts Vite middleware; `production` serves pre-built `dist/`. |
| `APP_URL` | No | Informational base URL for local hosting. |
| `INGEST_TOKEN` | No | If set, locks the bearer token for `/api/ingest`. If blank, a new random token is created on every restart. |
| `GEMINI_API_KEY` | No | Required **only** if you select **AI Remediation** in Patch Studio. Built-In mode works with zero key. |
| `DISABLE_HMR` | No | Set to `true` only if you want to turn off Vite file watching/HMR. |

> **Never commit `.env` to GitHub.** The repository's `.gitignore` already ignores `.env*` while keeping `.env.example`.

### 3. Run the Application

**Development mode:**
```bash
npm run dev
```

You should see:
```text
NessusPulse server listening on http://localhost:3000 (in-memory session mode)
```

Open your browser at:
- **`http://localhost:3000`**

**Production mode (optional):**
```bash
npm run build
NODE_ENV=production npm start
```

On Windows PowerShell:
```powershell
npm run build
$env:NODE_ENV="production"
npm start
```

> **In-Memory Notice:** Every time you stop the server (`Ctrl + C`) and start it again, NessusPulse starts completely empty with **zero leftover scans, logs, or JSON files**.

### 4. Available npm Scripts

| Command | What It Does |
| --- | --- |
| `npm run dev` | Starts `backend/server.js` on port `3000` with Vite middleware in dev mode |
| `npm run build` | Builds the React frontend (`frontend/`) into `dist/` |
| `npm start` | Starts `backend/server.js` (serves `dist/` when `NODE_ENV=production`) |
| `npm run lint` | Runs `node --check` syntax validation on all `backend/**/*.js` files and `vite.config.js` |
| `npm run clean` | Removes the compiled `dist/` directory |

---

## Part 2: VMware Networking Setup (Kali ↔ Windows)

You only need network access between Kali and Windows for **Method 2 (Python Live Watcher)** so Kali can `POST` findings to your Windows dashboard. **Method 1 (DevTools)** only downloads a `.json` file you upload in your browser.

1. In **VMware Pro**, open your Kali VM **Settings → Network Adapter** and choose either:
   - **NAT** (default — Kali can reach the Windows host via the VMnet8 gateway IP, e.g. `192.168.146.1`), or
   - **Bridged** (both machines share your LAN IP range, e.g. `192.168.1.x`).
2. Find your **Windows host IP** (in Windows PowerShell):
   ```powershell
   ipconfig
   ```
   - For **NAT**, copy the IPv4 address under **VMware Network Adapter VMnet8**.
   - For **Bridged**, copy the IPv4 address under your active **Wi-Fi / Ethernet** adapter.
3. Allow inbound **TCP port 3000** in Windows Defender Firewall *(if Kali gets a timeout reaching Windows)*:
   ```powershell
   New-NetFirewallRule -DisplayName "NessusPulse Local 3000" -Direction Inbound -Protocol TCP -LocalPort 3000 -Action Allow
   ```
4. Test connectivity from inside the **Kali terminal**:
   ```bash
   curl http://<YOUR_WINDOWS_IP>:3000/api/state
   ```
   You should receive JSON starting with `{"scans":[...],"findings":[...]}`.

---

## Part 3: Fetching Real Scan Data from Nessus Essentials

Nessus Essentials hides the Export/Report buttons in the UI, but your logged-in browser session still fetches live scan JSON from `https://127.0.0.1:8834/scans` and per-plugin details from `/scans/{scanId}/plugins/{pluginId}`.

Both collectors below automatically query **`/scans/{scanId}/plugins/{pluginId}`** (in batches of 5) so every imported finding matches Nessus 1:1 — including its exact **Description**, **Synopsis**, **Solution**, **CVSS Score & Vector**, **CVEs**, **Port/Protocol/Service**, and **Plugin Output**.

---

### Method 1: Browser DevTools Extractor (`extract_nessus.js`)

Best choice for quick, reliable exports — **no Python, no firewall rules, and no extra setup required.**

#### Step 1 — Copy the Extractor Script
1. Open NessusPulse in your browser and go to **Kali & Import → Kali Linux Bridge** (`/connect/bridge`).
2. In the scripts panel, keep **Browser DevTools (Easiest)** selected.
3. Click **Copy Code** (or **Download File** to save `extract_nessus.js`).

#### Step 2 — Log in to Nessus Essentials in Kali
1. Inside your Kali Linux VM, open Firefox or Chromium.
2. Go to **`https://localhost:8834`** (accept the self-signed certificate warning if shown).
3. Log in and make sure your target scan has finished running (status: `Completed`).

#### Step 3 — Run the Script in DevTools Console
1. On the Nessus Essentials tab, press **`F12`** (or `Ctrl + Shift + I`) to open **Developer Tools**.
2. Click the **Console** tab.
   - *First-time browser warning:* If Firefox/Chrome blocks pasting, type `allow pasting` and press **Enter**.
   - *Self-signed cert notice:* You can safely ignore `Strict-Transport-Security: ... untrustworthy` warnings.
3. Paste the full `extract_nessus.js` code into the Console and press **Enter**.

#### Step 4 — Handle Optional Prompts
The script runs **once** and exits automatically when finished:
1. **Token prompt (only if automatic detection fails):**
   - If you see a prompt asking for your `X-Cookie` token:
     1. Switch to the **Network** tab in DevTools.
     2. Refresh the Nessus page (or click **My Scans**).
     3. Click the **`/scans`** request.
     4. Under **Request Headers**, find **`X-Cookie`**, copy the hex string **after `token=`** (e.g. `a1b2c3d4...`), and paste it into the prompt.
2. **Scan ID prompt (when multiple scans exist):**
   - The script prints a table in the Console (`id`, `name`, `status`).
   - Enter the **ID** of the scan you want to export (or press **OK** to pick the default completed scan).

#### Step 5 — Wait for Download
Watch the Console progress messages:
```text
[NessusPulse 1/4] Requesting scan list from /scans ...
[NessusPulse 2/4] Reading summary for "Lab Scan" (ID 5) ...
[NessusPulse 3/4] Fetching exact descriptions & outputs for 42 plugin(s) ...
  Progress: 20/42 plugins fetched
  Progress: 42/42 plugins fetched
[NessusPulse 4/4] SUCCESS — downloaded nessus-5-lab-scan.json (42 findings with full Nessus descriptions & output). Finished!
```

Your browser automatically downloads **`nessus-<id>-<scan-name>.json`**.

#### Step 6 — Import into NessusPulse
1. Move/share that `.json` file to your Windows host (VMware Shared Folders, drag-and-drop, or open NessusPulse directly from Kali's browser at `http://<WINDOWS_IP>:3000`).
2. Open **Kali & Import → Kali Linux Bridge** (`/connect/bridge`).
3. Click **Choose Scan File** and select the downloaded `nessus-*.json` file.
4. *(Optional)* Edit the **Scan / File Label** so multiple exports stay easy to distinguish.
5. Click **Import X Findings**.
6. NessusPulse immediately imports the findings and **redirects you straight to the Remediation Hub (`/`)**.

---

### Method 2: Python Live Watcher (`nessus_bridge.py`)

Best choice when you want **automatic continuous syncing** from Kali Linux directly into your Windows dashboard while scans run or finish. Uses only Python's standard library — **zero `pip install` required**.

#### Step 1 — Start NessusPulse Locally on Windows
Make sure `npm run dev` (or `npm start`) is running on Windows on port `3000` and reachable from Kali (see [Part 2](#part-2-vmware-networking-setup-kali--windows)).

> **Important Note on Hosted Preview URLs:** Preview URLs (e.g. `ais-dev-*`) require a browser Google login cookie, so a CLI script cannot `POST` JSON directly to them (the server will return HTML instead of JSON). For live Python streaming, point `--ingest-url` to your local Windows server (`http://<WINDOWS_IP>:3000/api/ingest`) or a publicly published endpoint without login cookies.

#### Step 2 — Download `nessus_bridge.py`
1. In NessusPulse, open **Kali & Import → Kali Linux Bridge** (`/connect/bridge`).
2. Note your **POST Endpoint URL** and **Bearer Ingest Token** (automatically embedded inside the generated script).
   - *Tip:* If you want a fixed token that survives restarts, set `INGEST_TOKEN=your-secret` inside `.env`.
3. Switch the script tab to **Python Live Watcher**.
4. Click **Download File** to save `nessus_bridge.py` (or **Copy Code** and save it inside Kali).

#### Step 3 — Grab Your Nessus `X-Cookie` Session Token in Kali
1. Inside Kali Linux, log in to Nessus Essentials at **`https://localhost:8834`**.
2. Press **`F12`** to open DevTools and switch to the **Network** tab.
3. Click **My Scans** (or reload the page) so a request to **`scans`** appears.
4. Click the **`scans`** request → scroll to **Request Headers**.
5. Find **`X-Cookie: token=XXXXXXXXXXXXXXXXXXXX`**.
6. Copy only the value **after `token=`** (the script also strips `token=` automatically if you paste the full string).

#### Step 4 — Run `nessus_bridge.py` Inside Kali Terminal
Transfer `nessus_bridge.py` into Kali (or paste its contents into `nano nessus_bridge.py`), then run:

**Continuous live watching (polls every 30 seconds by default):**
```bash
python3 nessus_bridge.py \
  --nessus-token "YOUR_NESSUS_X_COOKIE_TOKEN" \
  --ingest-url "http://<YOUR_WINDOWS_IP>:3000/api/ingest"
```

**Sync once and exit immediately:**
```bash
python3 nessus_bridge.py \
  --nessus-token "YOUR_NESSUS_X_COOKIE_TOKEN" \
  --ingest-url "http://<YOUR_WINDOWS_IP>:3000/api/ingest" \
  --once
```

**Custom polling interval (minimum enforced: 10 seconds):**
```bash
python3 nessus_bridge.py \
  --nessus-token "YOUR_NESSUS_X_COOKIE_TOKEN" \
  --ingest-url "http://<YOUR_WINDOWS_IP>:3000/api/ingest" \
  --interval 60
```

#### Step 5 — Watch Findings Stream in Real Time
In the Kali terminal you should see:
```text
Watching Nessus Essentials (https://127.0.0.1:8834) -> http://192.168.146.1:3000/api/ingest
[nessus] Found 2 scan(s).
[fetch] Pulling exact plugin descriptions for 'Lab Subnet Scan' (42 plugins)...
[push] Sending 42 detailed findings from 'Lab Subnet Scan'...
[synced] Lab Subnet Scan -> +42 new, 0 updated
```

Every push updates charts, counts, the **Remediation Hub**, **All Findings**, **Hosts & Scans**, and **Recent Ingest Activity** immediately over Server-Sent Events (SSE). Press **`Ctrl + C`** in Kali anytime to stop watching.

#### CLI Flags Reference (`nessus_bridge.py`)

| Flag | Required? | Default | Description |
| --- | --- | --- | --- |
| `--nessus-token` | **Yes** | — | Session token from Nessus `X-Cookie: token=...` header |
| `--ingest-url` | No | Embedded dashboard URL | Override destination endpoint (e.g. `http://192.168.146.1:3000/api/ingest`) |
| `--interval` | No | `30` | Seconds between sync polls (minimum `10`) |
| `--once` | No | Off | Runs one full sync across all scans and exits |

---

### Method 3: Direct File Upload

If you already have a scan export (`.json` from Method 1, or `.nessus`, `.xml`, `.csv`, `.tsv`, `.txt` from Nessus Professional / other scanners):

1. Open **Kali & Import → Kali Linux Bridge** (`/connect/bridge`).
2. Click **Choose Scan File** and pick your file.
3. Review or customize the **Scan / File Label** and verify the detected format and finding count.
4. Click **Import X Findings** — you will be redirected automatically to **Remediation Hub (`/`)**.

---

## Testing the Live Pipeline (`Send Live Test Event`)

On **`/connect/bridge`**, the **Send Live Test Event** button does **not** connect to Nessus or fetch real vulnerability data. It sends a single built-in **sample finding** (under the scan name **"Kali Live Push Verification"**) to verify that the server ingest endpoint and real-time SSE updates are working properly.

You can delete that test scan anytime from **Kali & Import → Hosts & Scans (`/connect/hosts`)**, or reset everything with **Clear Session**.

---

## Working With Multiple Scan Files

- Each imported `.json`/`.nessus`/`.csv` file or synced Nessus scan is stored under its own unique **`scanId`** and **`scanName`**.
- In **Remediation Hub (`/`)**, use the **Imported Scan Files** selector to focus on a single file or view the **Breakdown by Exported Scan File** table.
- The **Immediate Remediation Queue** strictly groups findings by source file so findings from different exports never mix together.
- In **Scan Diff (`/scan-diff`)**, select any two scans (for example, a baseline scan and a post-patch re-scan) to automatically classify **Verified Fixed**, **Still Open**, and **New Findings**.

---

## Troubleshooting

| Symptom / Error | Cause | Fix |
| --- | --- | --- |
| `Nessus /scans returned HTTP 401` | Expired or invalid Nessus session token | Stay logged in to `https://localhost:8834`, re-copy the hex string after `token=` from **Network → `/scans` → `X-Cookie`**, and retry. |
| `Dashboard returned HTML instead of JSON` | Pushing from Kali to a login-protected preview URL (`ais-dev-*`) | Run NessusPulse locally on Windows (`npm run dev`) and pass `--ingest-url http://<WINDOWS_IP>:3000/api/ingest`. |
| `Dashboard POST returned HTTP 401` | Bearer token mismatch after server restart | The random `INGEST_TOKEN` regenerates on restart. Re-download `nessus_bridge.py` from `/connect/bridge`, or set a fixed `INGEST_TOKEN=` in `.env`. |
| Connection timed out from Kali to Windows `:3000` | Windows Firewall blocking port `3000` or wrong VMware gateway IP | Re-check `ipconfig` (VMnet8 for NAT / LAN adapter for Bridged) and allow inbound TCP `3000` in Windows Firewall. |
| `GEMINI_API_KEY is not configured on the server` | Clicked **AI Remediation** without a key in `.env` | Either switch to **Built-In (Instant)** mode (works with zero API key), or add your key to `GEMINI_API_KEY=` in `.env` and restart the server. |
| `Token is locked by INGEST_TOKEN environment variable` | Clicked **Rotate Token** while `INGEST_TOKEN` is set in `.env` | Expected behavior — leave `INGEST_TOKEN=` blank in `.env` if you want UI-based rotation. |
| Old data disappeared after restarting server | Ephemeral in-memory mode by design | NessusPulse intentionally does not store scans on disk. Re-import your saved `.json` file or re-run `nessus_bridge.py`. |
| Vulnerability description looks short/generic | File was exported without per-plugin details | Re-export using the latest `extract_nessus.js` or `nessus_bridge.py` from `/connect/bridge`, which fetch `/scans/{scanId}/plugins/{pluginId}`. |
| `Strict-Transport-Security: ... untrustworthy` in DevTools | Nessus Essentials uses a local self-signed HTTPS certificate | Safe to ignore in your Kali lab browser console. |
| Port `3000` already in use | Another process is bound to `3000` | Stop the other process or change `PORT=3001` in `.env` and restart. |
