# NessusPulse

**NessusPulse** is a real-time **Post-Scan Remediation & Instant Patch Command Center** built for **Nessus Essentials (free tier)** running on **Kali Linux inside VMware Pro** and viewed from a **Windows** browser.

Nessus Essentials restricts built-in Export and Report features in its UI. NessusPulse solves that workflow by ingesting real scan data (including exact per-plugin descriptions, CVSS vectors, CVEs, and scanner outputs), separating every imported scan file cleanly, generating OS-specific remediation playbooks and downloadable patch scripts, verifying fixes across re-scans, and exporting standard vulnerability reports in multiple formats — all inside an **ephemeral in-memory session** that clears automatically when the server stops.

> Looking for installation instructions and step-by-step Nessus data extraction guides (Browser DevTools & Python Live Watcher)? See **[SETUP_AND_NESSUS_GUIDE.md](./SETUP_AND_NESSUS_GUIDE.md)**.

---

## Table of Contents

1. [Key Highlights](#key-highlights)
2. [Tech Stack](#tech-stack)
3. [Project Structure](#project-structure)
4. [Application Routes & Pages](#application-routes--pages)
5. [Core Features & Functionality](#core-features--functionality)
   - [In-Memory Ephemeral Session Storage](#in-memory-ephemeral-session-storage)
   - [Remediation Hub (`/`)](#remediation-hub-)
   - [Patch Studio (`/patch-studio`)](#patch-studio-patch-studio)
   - [Scan Diff Verification (`/scan-diff`)](#scan-diff-verification-scan-diff)
   - [All Findings Explorer (`/vulnerabilities`)](#all-findings-explorer-vulnerabilities)
   - [Finding Detail Drawer](#finding-detail-drawer)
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

### In-Memory Ephemeral Session Storage

- On every server start, NessusPulse initializes an **empty in-memory store** (`scans: []`, `findings: []`, `timeline: []`).
- Nothing is written to disk — no database, no JSON cache, and no persistent log files.
- Data exists **only while the server process is running**, populated via:
  - Importing a scan file (`.json`, `.nessus`, `.xml`, `.csv`, `.tsv`, `.txt`)
  - Streaming live results from Kali Linux via `nessus_bridge.py`
  - Optional manual sample lab load (`Load Sample Lab` on the empty Remediation Hub) or **Send Live Test Event**
- Stopping the server (`SIGINT` / `SIGTERM`) or clicking **Clear Session** in the sidebar immediately wipes all scans, findings, playbooks, and recent ingest events across all connected clients.

### Remediation Hub (`/`)

- **Empty-State Onboarding:** When no data is loaded yet, displays quick actions to jump to **Kali & Import** or load an optional in-memory VMware lab sample scan.
- **Imported Scan Files Selector:** Filter dashboard KPIs, charts, and queues to **All Files** or any single imported scan file.
- **Breakdown by Exported Scan File Table:** Displays each imported scan file side-by-side with its finding counts by severity (`Critical`, `High`, `Medium`, `Low`, `Info`), open/resolved status, and quick filtering so separate exports never blend together.
- **Risk Reduction Projection Chart:** Recharts visualization tracking how resolving Critical and High findings lowers aggregate CVSS exposure.
- **Immediate Remediation Queue:** Prioritizes Critical & High findings **strictly grouped by source scan file**, with one-click navigation into the **Finding Detail Drawer** or **Patch Studio**.
- **Auto-Redirect on Import:** Completing a file import automatically refreshes state, scrolls to top, and redirects straight to `/`.

### Patch Studio (`/patch-studio`)

Focused on **Critical** and **High** findings, transforming scan detections into actionable remediation:

- **Priority Queue & Scan Filter:** Filter open/resolved Critical & High findings by scan file and select up to **6 findings** for batch script bundling.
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
- **Playbook Source Label:** Each generated playbook explicitly shows whether it came from **Built-In Engine** or **AI Remediation**.
- **4-Tab Interactive Workspace:**
  1. **Patch Steps:** Checkable step-by-step instructions with root/Admin indicators, one-click command copy, and server-synced completion progress.
  2. **Auto Script:** Downloadable `.sh` (Bash) or `.ps1` (PowerShell) defensive script with backup directory creation and snapshot warning.
  3. **Verify Fix:** Validation commands and expected results to prove the vulnerability is patched.
  4. **Rollback:** Step-by-step recovery guidance if a patched service fails to start.
- **Batch Patch Bundler:** Combines up to 6 selected Critical/High findings into one combined downloadable `.sh` or `.ps1` script with per-finding headers and verification checklists.

### Scan Diff Verification (`/scan-diff`)

- Choose any **Baseline Scan** and **Re-Scan / Verification Scan** to compare findings automatically.
- Classifies findings into:
  - **Verified Fixed** (present in baseline, absent in re-scan)
  - **Still Open / Persistent** (present in both)
  - **New Findings** (newly introduced in re-scan)
- Includes visual summary breakdown, status filter tabs, and one-click jump into **Patch Studio** for persistent or newly discovered Critical/High issues.

### All Findings Explorer (`/vulnerabilities`)

- Search across plugin names, IDs, CVEs, hosts, services, and descriptions.
- Filter by **Severity**, **Host**, **Status** (`Open`, `In Progress`, `Resolved`, `Accepted`), and **Source Scan File**.
- Sortable findings view with instant **Finding Detail Drawer** inspection and direct **CSV Export** of the currently filtered rows.

### Finding Detail Drawer

Clicking any vulnerability across the app opens a slide-over panel displaying:

- Severity, CVSS score, **CVSS Vector**, Plugin ID, and CVEs (with exploit availability notice when flagged).
- **Interactive Remediation Status** switcher (`Open`, `In Progress`, `Resolved`, `Accepted`).
- **Source Scan / File** label, Host IP, Hostname, Port / Protocol / Service, and Plugin Family.
- **Exact Nessus Metadata:** Synopsis, full Technical Description (matching Nessus verbatim when imported via the updated collectors or Nessus exports), Baseline Nessus Solution Hint, and raw **Plugin Output**.
- Quick jump button to open Critical/High findings directly in **Patch Studio**.

### Kali & Import Hub (`/connect/bridge` & `/connect/hosts`)

- **Import Nessus Scan File** (`/connect/bridge`): Simple single-card importer accepting `.json`, `.nessus`, `.xml`, `.csv`, `.tsv`, and `.txt` files. Displays an editable **Scan / File Label** (auto-filled from the filename) and parsed finding count before importing — redirecting immediately to `/` upon success.
- **Free-Tier Extraction Bridge Overview:** Explains VMware networking, token-based extraction without a paid Nessus license, and live SSE sync status. Includes the **Send Live Test Event** button (sends a *simulated* sample event to verify the dashboard's ingest & SSE pipeline — does not read Nessus directly).
- **Ingest Endpoint & Token Credentials:** Displays the live `POST /api/ingest` URL and bearer token with one-click copy and **Rotate Token** (disabled if locked via `INGEST_TOKEN` in `.env`).
- **Collector Scripts (Copy & Download):**
  - **Browser DevTools (Easiest)** — downloads `extract_nessus.js`
  - **Python Live Watcher** — downloads `nessus_bridge.py`
- **Recent Ingest Activity:** Real-time log of the latest 15 session push/import events (deduplicated).
- **Hosts & Scans** (`/connect/hosts`): Lists all discovered hosts with severity breakdowns and allows deleting individual scan files from the current session.

### Standard Report Builder & Multi-Format Export

Accessible from the **Export Report** button in the top header on every page:

- **Two Report Modes:**
  - **Summarised Report:** Executive KPI overview, severity distribution, scan summary, and concise vulnerability tables.
  - **Full Detailed Report:** Complete technical report containing **every** included vulnerability with full metadata, CVSS vector, CVEs, synopsis, exact technical description, risk & impact notes, scanner plugin output, Nessus remediation guidance, generated patch playbooks, verification commands, and rollback steps.
- **Customizable Metadata & Scope:** Report title, organization/lab name, prepared-by name, classification level (`Confidential`, `Internal`, `Restricted`, `Public`), severity scope (`All Severities`, `Critical & High`, `Crit / High / Med`), and optional section toggles (Executive Summary, Risk Matrix, Scan Inventory, Playbooks, Remediation Checklist).
- **Live In-Modal Preview** before downloading.
- **Supported Export Formats:**
  - **PDF** (generated directly via `jsPDF` + `jsPDF-AutoTable`)
  - **HTML** (standalone styled document with strict XSS HTML-escaping)
  - **Markdown (`.md`)**
  - **Plain Text (`.txt`)**
  - **CSV**
  - **JSON** (full scan + finding archive)
  - **Print** (dedicated `@media print` layout)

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
