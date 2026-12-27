# NessusPulse

**NessusPulse** is a real-time **Post-Scan Remediation & Instant Patch Command Center** built for **Nessus Essentials (free tier)** running on **Kali Linux inside VMware Pro** and viewed from a **Windows** browser.

Nessus Essentials restricts built-in Export and Report features in its UI. NessusPulse solves that workflow by ingesting real scan data (including exact per-plugin descriptions, CVSS vectors, CVEs, and scanner outputs), separating every imported scan file cleanly, generating OS-specific remediation playbooks and downloadable patch scripts, verifying fixes across re-scans, and exporting standard vulnerability reports in multiple formats — all inside an **ephemeral in-memory session** that clears automatically when the server stops.

<img width="1916" height="971" alt="image" src="https://github.com/user-attachments/assets/c9a91ecc-a324-41bb-a8cf-c0538c0b8d4e" />

> Looking for installation instructions and step-by-step Nessus data extraction guides (Browser DevTools & Python Live Watcher)? See **[SETUP_AND_NESSUS_GUIDE.md](./SETUP_AND_NESSUS_GUIDE.md)**.

---

## Table of Contents

1. [Key Highlights](#key-highlights)
2. [Tech Stack](#tech-stack)
3. [Project Structure](#project-structure)
4. [Application Routes & Pages](#application-routes--pages)
5. [Core Features & Functionality](#core-features--functionality)
   - [Remediation Hub (`/`)](#remediation-hub-)
   - [Patch Studio (`/patch-studio`)](#patch-studio-patch-studio)
   - [Scan Diff Verification (`/scan-diff`)](#scan-diff-verification-scan-diff)
   - [All Findings Explorer (`/vulnerabilities`)](#all-findings-explorer-vulnerabilities)
   - [Kali & Import Hub (`/connect/bridge` & `/connect/hosts`)](#kali--import-hub-connectbridge--connecthosts)
   - [Standard Report Builder & Multi-Format Export](#standard-report-builder--multi-format-export)
6. [Backend API Reference](#backend-api-reference)
7. [Security & Privacy Model](#security--privacy-model)
8. [Documentation Index](#documentation-index)

---

## Key Highlights

- **Zero Permanent Storage:** No database, no JSON files written to disk, and no persistent scan logs. Every start begins completely clean; stopping the server wipes all session data immediately.
- **Exact Nessus Data Fidelity:** Collector scripts query `/scans/{scanId}/plugins/{pluginId}` directly so every vulnerability displays its true Nessus description, synopsis, solution hint, CVSS score/vector, CVEs, and scanner plugin output.
- **Strict Multi-File Separation:** Importing multiple scan files never mixes findings together silently — every scan is tracked by name and grouped separately in the Remediation Hub, filterable across all views.
- **Real-Time Sync (SSE):** Server-Sent Events push new findings, playbook generation, status updates, and session wipes to open browsers instantly.
- **Built-In + Optional AI Remediation:** Works 100% locally out of the box using the built-in instant playbook engine (10 targeted rules + 1 generic fallback), with an optional server-side **AI Remediation** mode powered by the Gemini API for plugin-specific custom plans.
- **Multi-Format Standard Reporting:** Export **Summarised** or **Full Detailed** security reports as **PDF**, **HTML**, **Markdown**, **TXT**, **CSV**, **JSON**, or **Print**.
- **Clean Light-Mode UI:** Consistent light theme with a `#00AA8A` header bar, white typography, responsive desktop sidebar, and mobile drawer navigation.

---

## Tech Stack

| Layer | Technology |
| --- | --- |
| **Frontend** | React 19, Vite 8, React Router 7, Tailwind CSS 4, Lucide Icons |
| **Charts & Visualization** | Recharts |
| **Reporting & Exports** | jsPDF, jsPDF-AutoTable, Blob Downloads (HTML, MD, TXT, CSV, JSON) |
| **Backend** | Node.js (ESM, JavaScript), Express 4, Server-Sent Events (SSE) |
| **Optional AI Engine** | `@google/genai` (server-side only, via `GEMINI_API_KEY`) |
| **Data Extraction** | Browser DevTools script (`extract_nessus.js`), Python 3 watcher (`nessus_bridge.py`) |

---

## Project Structure

The project uses cleanly separated **`backend/`** and **`frontend/`** directories with a single root `package.json` serving both on port `3000`:

```text
.
├── backend/
│   ├── server.js                      # Express bootstrap, /api mounting, Vite middleware / dist serve
│   ├── middleware/
│   │   └── auth.js                    # Same-origin guard & timing-safe bearer token verification
│   ├── routes/
│   │   ├── index.js                   # Central /api router
│   │   ├── state.routes.js            # GET /state, GET /stream (SSE), sample & wipe routes
│   │   ├── bridge.routes.js           # Bridge config, token rotation, /ingest, live test event
│   │   ├── scans.routes.js            # Scan import & deletion routes
│   │   ├── findings.routes.js         # Status updates, playbook generation, step checklist
│   │   └── remediation.routes.js      # Batch patch script bundle generator
│   ├── services/
│   │   ├── offlinePlaybooks.js        # Built-in instant remediation engine (10 rules + 1 fallback)
│   │   ├── aiRemediation.js           # Optional server-side Gemini AI remediation engine
│   │   └── sse.js                     # SSE client registry, keep-alive pings & broadcast helper
│   ├── store/
│   │   ├── sessionStore.js            # Ephemeral in-memory session state, ingest deduplication
│   │   └── sampleData.js              # Optional in-memory VMware lab sample scan generator
│   └── utils/
│       └── sanitize.js                # Input sanitization, CVSS/severity normalization, timeline calc
│
├── frontend/
│   ├── index.html                     # HTML entry point
│   └── src/
│       ├── main.jsx                   # React root wrapped in BrowserRouter
│       ├── App.jsx                    # Persistent shell, header, sidebar, SSE client, route outlet
│       ├── index.css                  # Tailwind CSS & print styling
│       ├── routes/
│       │   └── routes.js              # Centralized URL paths, nav items & page titles
│       ├── pages/
│       │   ├── RemediationHubPage.jsx # Route: /
│       │   ├── PatchStudioPage.jsx    # Route: /patch-studio
│       │   ├── ScanDiffPage.jsx       # Route: /scan-diff
│       │   ├── AllFindingsPage.jsx    # Route: /vulnerabilities
│       │   └── ConnectHubPage.jsx     # Route: /connect/* (/bridge, /hosts)
│       ├── components/
│       │   ├── OverviewView.jsx       # Hub KPIs, scan selector, file breakdown, chart & queue
│       │   ├── PatchStudioView.jsx    # Priority queue, OS selector, engine toggle & playbook tabs
│       │   ├── ScanDiffView.jsx       # Baseline vs re-scan comparison & verification
│       │   ├── VulnerabilitiesView.jsx# Searchable, filterable findings table & CSV export
│       │   ├── KaliBridgeView.jsx     # Simple file upload, credentials, script tabs & activity log
│       │   ├── HostsScansView.jsx     # Host inventory & imported scan management
│       │   ├── FindingDrawer.jsx      # Slide-over inspector with exact Nessus descriptions/output
│       │   ├── ReportBuilderModal.jsx # Summarised & Full Detailed report preview & exporter
│       │   ├── PrintableReport.jsx    # Dedicated print-view report markup
│       │   └── SeverityIndicator.jsx  # Consistent severity, status & relative time helpers
│       ├── utils/
│       │   ├── bridgeScripts.js       # Generator for extract_nessus.js & nessus_bridge.py
│       │   ├── parsers.js             # Parser for JSON, .nessus/XML, CSV/TSV & CSV exporter
│       │   └── reportGenerator.js     # PDF, HTML (XSS-escaped), Markdown & TXT report builders
│       └── types/
│           └── nessus.js              # Shared severity ordering, colors & target OS constants
│
├── .env.example                       # Environment variable template (safe blank defaults)
├── jsconfig.json                      # JavaScript path alias & JSX config
├── package.json                       # Root scripts & dependencies
├── vite.config.js                     # Vite config (root: frontend/, build outDir: dist/)
├── README.md                          # Feature & functionality documentation (this file)
└── SETUP_AND_NESSUS_GUIDE.md          # Setup & step-by-step Nessus extraction guide
```

---

## Application Routes & Pages

Every view has its own dedicated URL route via `react-router-dom`, supporting browser Back/Forward navigation, bookmarks, and full page refreshes:

| Route | Page | Purpose |
| --- | --- | --- |
| `/` | **Remediation Hub** | Executive summary, per-file breakdown, risk reduction chart, and file-grouped remediation queue |
| `/patch-studio` | **Patch Studio** | OS-specific remediation playbooks, patch scripts, verification commands, rollback & batch bundling |
| `/scan-diff` | **Scan Diff** | Compare a baseline scan against a re-scan to prove fixed, persistent, and new findings |
| `/vulnerabilities` | **All Findings** | Full searchable and filterable vulnerability inventory with CSV export |
| `/connect/bridge` | **Kali Linux Bridge** | Scan file importer, ingest URL/token credentials, DevTools & Python scripts, live push log |
| `/connect/hosts` | **Hosts & Scans** | Per-host vulnerability risk summary and scan deletion controls |

Unknown routes safely redirect to `/`.

---

## Core Features & Functionality

### Remediation Hub (`/`)

- Provides a centralized dashboard with scan-wise vulnerability breakdowns and severity statistics.
- Visualizes risk reduction through CVSS-based charts and tracks open/resolved findings.
- Prioritizes Critical and High vulnerabilities in a scan-wise remediation queue.
<img width="1916" height="971" alt="image" src="https://github.com/user-attachments/assets/389854f2-533b-4105-a013-a9f7bdcd5091" />

### Patch Studio (`/patch-studio`)

Focused on **Critical** and **High** findings, transforming scan detections into actionable remediation:

- **Target OS Selection:** Generates commands specifically for:
  - `Ubuntu / Debian Linux`
  - `Kali Linux / Lab VM`
  - `RHEL / CentOS / Rocky`
  - `Windows Server / 10 / 11`
  - `Docker / Container`
- **Two Playbook Engines:**
  - **Built-In (Instant)** *(Default — zero API key required)*: Runs 100% locally in `backend/services/offlinePlaybooks.js` with **11 templates**:
    - **10 targeted rules:** MS17-010/EternalBlue/SMBv1, SMB Signing, BlueKeep/RDP (3389/NLA), OpenSSH/regreSSHion/CBC ciphers, Log4j/Log4Shell, vsftpd 2.3.4 backdoor, legacy inetd services (`rsh`/`rlogin`/`rexec`/`telnet`), Databases (`MySQL`/`MariaDB`/`Redis`/`PostgreSQL`), TLS 1.0/1.1 & self-signed SSL certificates, and Web servers (`Apache`/`PHP`/`Tomcat`/`HTTP TRACE`/`CGI`).
    - **1 generic fallback template:** Automatically kicks in for any plugin outside those 10 rules, filling in that finding's synopsis, port/protocol, CVSS score, and Nessus solution hint with safe OS updates, firewall rules, service lookups, `nmap` re-checks, and rollback guidance.
  - **AI Remediation** *(Optional — server-side Gemini API)*: Uses `@google/genai` with `GEMINI_API_KEY` on the server to produce custom, plugin-specific defensive remediation playbooks tailored directly to the finding's CVE, description, solution hint, and raw plugin output. Never silently falls back on error — clearly surfaces missing/invalid key or quota messages.
    
  ![Patch Steps and Remediation Playbook](https://github.com/user-attachments/assets/8b8a15ca-29a6-43b3-a7b0-caa9411e27d0)
  
- **4-Tab Interactive Workspace:**
  1. **Patch Steps:** Checkable remediation instructions with root/Admin privilege indicators, one-click command copying, and synchronized completion progress.
  2. **Auto Script:** Generates downloadable defensive Bash (`.sh`) or PowerShell (`.ps1`) scripts with backup directory creation and snapshot warnings.
  3. **Verify Fix:** Provides validation commands and expected outputs to confirm successful vulnerability remediation.
  4. **Rollback:** Provides recovery instructions to restore previous configurations if remediation causes service issues.

  ![Auto Script Generation](https://github.com/user-attachments/assets/d8adf5f2-162a-43c4-9212-c3fcce4956b7)
  
- **Batch Patch Bundler:** Combines up to 6 selected Critical/High findings into one combined downloadable `.sh` or `.ps1` script with per-finding headers and verification checklists.

### Scan Diff Verification (`/scan-diff`)

- Choose any **Baseline Scan** and **Re-Scan / Verification Scan** to compare findings automatically.
- Classifies findings into:
  - **Verified Fixed** (present in baseline, absent in re-scan)
  - **Still Open / Persistent** (present in both)
  - **New Findings** (newly introduced in re-scan)
- Includes visual summary breakdown, status filter tabs, and one-click jump into **Patch Studio** for persistent or newly discovered Critical/High issues.
<img width="1917" height="967" alt="image" src="https://github.com/user-attachments/assets/d5bb8462-33d9-4cc2-b910-7ffc7f4b4192" />

### All Findings Explorer (`/vulnerabilities`)

- Search across plugin names, IDs, CVEs, hosts, services, and descriptions.
- Filter by **Severity**, **Host**, **Status** (`Open`, `In Progress`, `Resolved`, `Accepted`), and **Source Scan File**.
- Sortable findings view with instant **Finding Detail Drawer** inspection and direct **CSV Export** of the currently filtered rows.
<img width="1916" height="967" alt="image" src="https://github.com/user-attachments/assets/0f1ac3b6-0468-493a-a82f-3df0a34ff945" />

### Kali & Import Hub (`/connect/bridge` & `/connect/hosts`)

- Imports Nessus scan files in JSON, Nessus/XML, CSV, TSV, and TXT formats.
- Provides Browser DevTools and Python Live Watcher scripts for extracting and streaming scan data from Kali Linux.
- Manages ingestion URLs, bearer tokens, live activity monitoring, and host-wise scan summaries.
<img width="1907" height="941" alt="image" src="https://github.com/user-attachments/assets/a3e47c59-4d94-4be4-aaed-62b89bc23abb" />
<img width="1897" height="966" alt="image" src="https://github.com/user-attachments/assets/17a4204f-3d38-490f-bc0c-f11f09fb850d" />

### Standard Report Builder & Multi-Format Export

- Generates Summarised and Full Detailed vulnerability assessment reports.
- Supports customizable report metadata, severity scope, classification, and section selection with live preview.
- Exports reports in PDF, HTML, Markdown, TXT, CSV, JSON, and Print formats.
<img width="1902" height="961" alt="image" src="https://github.com/user-attachments/assets/1a9a330b-4b12-4610-a61a-2a6062aee8d2" />

---

## Backend API Reference

All API routes are mounted under `/api` inside `backend/routes/`:

| Method | Endpoint | Auth | Description |
| --- | --- | --- | --- |
| `GET` | `/api/stream` | Same-Origin | Server-Sent Events stream (`state:init`, `state:updated`, keep-alive pings) |
| `GET` | `/api/state` | Public (local) | Snapshot of scans, findings, timeline, recent events & connected client count |
| `POST` | `/api/store/wipe` | Same-Origin | Clears the entire in-memory session and broadcasts reset |
| `POST` | `/api/sample/restore` | Same-Origin | Loads the optional VMware lab sample scan into memory |
| `POST` | `/api/sample/clear` | Same-Origin | Removes only sample findings while keeping real imports |
| `GET` | `/api/bridge/config` | Same-Origin | Returns current `ingestUrl`, `ingestToken`, SSE count & event log |
| `POST` | `/api/bridge/rotate-token` | Same-Origin | Generates a new random bearer token (unless locked by `INGEST_TOKEN`) |
| `POST` | `/api/ingest` | Bearer Token | External collector push endpoint (`Authorization: Bearer <token>` or `X-Ingest-Token`) |
| `POST` | `/api/bridge/test-event` | Same-Origin | Injects a simulated test finding to verify the live SSE pipeline |
| `POST` | `/api/scans/import` | Same-Origin | Imports parsed scan findings from the frontend file uploader |
| `DELETE` | `/api/scans/:id` | Same-Origin | Deletes a specific scan file and all of its findings |
| `PATCH` | `/api/findings/:id` | Same-Origin | Updates a finding's remediation status |
| `POST` | `/api/findings/:id/playbook` | Same-Origin | Generates a Built-In or AI Remediation playbook (`mode: "offline" \| "ai"`) |
| `PATCH` | `/api/findings/:id/playbook-steps` | Same-Origin | Saves checked remediation step IDs |
| `POST` | `/api/remediate/bundle` | Same-Origin | Bundles up to 6 Critical/High playbooks into one `.sh` or `.ps1` script |

---

## Security & Privacy Model

- **Zero Disk Persistence:** Scan reports and vulnerability outputs remain strictly in RAM for the lifetime of the server process.
- **Server-Only AI Credentials:** `GEMINI_API_KEY` is read exclusively by `backend/services/aiRemediation.js` and is never exposed to client bundles.
- **Timing-Safe Collector Auth:** `/api/ingest` validates tokens using `crypto.timingSafeEqual`.
- **Same-Origin Request Guards:** Mutating dashboard endpoints verify `X-Requested-With: NessusPulse` or matching `Origin` header.
- **XSS-Safe Reporting:** All dynamic fields rendered into exported standalone HTML reports pass through strict HTML entity escaping.
- **Input Sanitization:** Incoming findings are stripped of control characters, length-capped, normalized for CVSS/severity, and CVE-validated via regex.
- **Safe Remediation Scripts:** Generated Bash and PowerShell playbooks are strictly defensive and never executed automatically on the server — they are provided for manual review and execution inside your target VM after taking a snapshot.

---

## Documentation Index

- **[README.md](./README.md)** — Complete overview of features, architecture, routes, and API reference *(this document)*.
- **[SETUP_AND_NESSUS_GUIDE.md](./SETUP_AND_NESSUS_GUIDE.md)** — Step-by-step project setup, `.env` configuration, VMware networking, and full walkthroughs for fetching real Nessus Essentials scan data using **Browser DevTools** (`extract_nessus.js`), **Python Live Watcher** (`nessus_bridge.py`), and **File Upload**.
