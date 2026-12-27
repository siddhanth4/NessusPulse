import { useEffect, useMemo, useRef, useState } from "react";
import { Check, Copy, Download, FileText, Radio, RefreshCw, Upload } from "lucide-react";
import {
  buildDevToolsExtractorScript,
  buildPythonBridgeScript
} from "../utils/bridgeScripts";
import { parseNessusInput } from "../utils/parsers";
import { formatRelativeTime } from "./SeverityIndicator";
function downloadTextFile(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
function KaliBridgeView({
  recentEvents,
  onSendTestEvent,
  onImportPayload,
  isBusy,
  sseConnected
}) {
  const [config, setConfig] = useState(null);
  const [error, setError] = useState("");
  const [copiedKey, setCopiedKey] = useState(null);
  const [activeTab, setActiveTab] = useState("devtools");
  const fileInputRef = useRef(null);
  const [selectedFileName, setSelectedFileName] = useState("");
  const [scanName, setScanName] = useState("");
  const [parsedFile, setParsedFile] = useState(null);
  const [fileError, setFileError] = useState("");
  async function loadConfig() {
    setError("");
    try {
      const res = await fetch("/api/bridge/config", {
        headers: { "X-Requested-With": "NessusPulse" }
      });
      if (!res.ok) throw new Error("Unable to load bridge credentials.");
      const data = await res.json();
      setConfig(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Connection failed.");
    }
  }
  useEffect(() => {
    void loadConfig();
  }, []);
  async function rotateToken() {
    setError("");
    try {
      const res = await fetch("/api/bridge/rotate-token", {
        method: "POST",
        headers: { "X-Requested-With": "NessusPulse" }
      });
      const data = await res.json();
      if (!res.ok) throw new Error(data.error || "Could not rotate token.");
      setConfig((prev) => prev ? { ...prev, ingestToken: data.ingestToken } : prev);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to rotate token.");
    }
  }
  function copyValue(key, value) {
    void navigator.clipboard.writeText(value);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1800);
  }
  const devToolsScript = useMemo(() => buildDevToolsExtractorScript(), []);
  const pythonScript = useMemo(
    () => buildPythonBridgeScript(
      config?.ingestUrl || `${window.location.origin}/api/ingest`,
      config?.ingestToken || "<INGEST_TOKEN>"
    ),
    [config]
  );
  const activeCode = activeTab === "devtools" ? devToolsScript : pythonScript;
  function handleFileSelected(e) {
    const file = e.target.files?.[0];
    if (!file) return;
    setFileError("");
    setParsedFile(null);
    setSelectedFileName(file.name);
    const defaultName = file.name.replace(/\.(json|csv|tsv|xml|nessus|txt)$/i, "");
    const reader = new FileReader();
    reader.onload = () => {
      if (typeof reader.result !== "string") {
        setFileError("Could not read the selected file.");
        return;
      }
      const result = parseNessusInput(reader.result, { scanName: defaultName });
      if (!result || result.findings.length === 0) {
        setFileError("No valid Nessus findings were detected in this file. Try a .json, .nessus, .xml, or .csv export.");
        return;
      }
      setScanName(result.scanName || defaultName);
      setParsedFile(result);
    };
    reader.onerror = () => {
      setFileError("Failed to read the selected file.");
    };
    reader.readAsText(file);
    e.target.value = "";
  }
  async function handleCommitFileImport() {
    if (!parsedFile || parsedFile.findings.length === 0) return;
    setFileError("");
    const ok = await onImportPayload({
      scanName: scanName.trim() || parsedFile.scanName,
      target: parsedFile.target || "Unknown Target",
      source: parsedFile.formatDetected.includes("JSON") ? "devtools-extractor" : "file-upload",
      findings: parsedFile.findings
    });
    if (ok) {
      setParsedFile(null);
      setSelectedFileName("");
      setScanName("");
    } else {
      setFileError("Import failed. Please verify the app server is running and try again.");
    }
  }
  return <div className="space-y-6">
      {
    /* Simple File Import Card */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-6 space-y-4">
        <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-4">
          <div>
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              Import Nessus Scan File
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-1">
              Choose an exported <span className="font-mono">.json</span>, <span className="font-mono">.nessus</span>, <span className="font-mono">.xml</span>, or <span className="font-mono">.csv</span> scan file to load it straight into the Remediation Hub.
            </p>
          </div>
          <div className="shrink-0">
            <button
    type="button"
    onClick={() => fileInputRef.current?.click()}
    disabled={isBusy}
    className="inline-flex items-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-[#00AA8A] text-white hover:bg-[#009477] transition-colors whitespace-nowrap disabled:opacity-50"
  >
              <Upload className="w-3.5 h-3.5" />
              Choose Scan File
            </button>
            <input
    ref={fileInputRef}
    type="file"
    accept=".json,.csv,.tsv,.xml,.nessus,.txt"
    onChange={handleFileSelected}
    className="hidden"
  />
          </div>
        </div>

        {fileError && <p className="text-xs text-red-600 dark:text-red-400">{fileError}</p>}

        {parsedFile && <div className="flex flex-col md:flex-row md:items-end gap-3 pt-3 border-t border-slate-200 dark:border-slate-800">
            <div className="flex-1 min-w-0">
              <label htmlFor="bridge-scan-name" className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
                Scan / File Label
              </label>
              <input
    id="bridge-scan-name"
    type="text"
    value={scanName}
    onChange={(e) => setScanName(e.target.value)}
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-[#00AA8A]/30"
  />
              <p className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 inline-flex items-center gap-1.5">
                <FileText className="w-3.5 h-3.5 text-[#008269]" />
                <span>{selectedFileName}</span>
                <span aria-hidden="true">·</span>
                <span>{parsedFile.formatDetected}</span>
                <span aria-hidden="true">·</span>
                <span className="font-semibold text-slate-900 dark:text-slate-100 tabular-nums">
                  {parsedFile.findings.length} findings ready
                </span>
              </p>
            </div>
            <button
    type="button"
    onClick={handleCommitFileImport}
    disabled={isBusy}
    className="px-4 py-2 text-xs font-medium rounded-lg bg-red-600 text-white hover:bg-red-700 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
  >
              Import {parsedFile.findings.length} Findings
            </button>
          </div>}
      </div>

      {
    /* Architecture Explainer */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-6">
        <div className="flex flex-col lg:flex-row lg:items-start lg:justify-between gap-4">
          <div className="max-w-2xl">
            <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
              Free-Tier Extraction Bridge (Windows ↔ VMware Pro ↔ Kali Linux)
            </h2>
            <p className="mt-1.5 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
              Nessus Essentials hides the Export and Report buttons in the UI, but your local browser session inside Kali
              still reads live scan findings over <span className="font-mono text-xs">https://127.0.0.1:8834/scans</span>.
              Use either the zero-key DevTools script or the Python real-time watcher below to stream findings into this dashboard.
            </p>
          </div>
          <button
    type="button"
    onClick={onSendTestEvent}
    disabled={isBusy}
    className="inline-flex items-center justify-center gap-2 px-4 py-2 text-xs font-medium rounded-lg bg-red-600 text-white hover:bg-red-700 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
  >
            <Radio className="w-3.5 h-3.5" />
            Send Live Test Event
          </button>
        </div>

        <div className="mt-5 grid grid-cols-1 md:grid-cols-3 gap-4 border-t border-slate-200 dark:border-slate-800 pt-5 text-xs">
          <div>
            <div className="font-semibold text-slate-900 dark:text-slate-100">1. VMware Network Mode</div>
            <p className="mt-1 text-slate-600 dark:text-slate-400 leading-relaxed">
              With NAT or Bridged networking in VMware Pro, Kali can reach your Windows host and HTTPS endpoints directly.
            </p>
          </div>
          <div>
            <div className="font-semibold text-slate-900 dark:text-slate-100">2. Extract Without License</div>
            <p className="mt-1 text-slate-600 dark:text-slate-400 leading-relaxed">
              Log in to Nessus Essentials in Kali&apos;s browser, then run <span className="font-mono">extract_nessus.js</span> in DevTools or copy the <span className="font-mono">X-Cookie</span> token for Python.
            </p>
          </div>
          <div>
            <div className="font-semibold text-slate-900 dark:text-slate-100">3. Instant Chart Sync</div>
            <p className="mt-1 text-slate-600 dark:text-slate-400 leading-relaxed">
              Stream status: {sseConnected ? "Connected via live Server-Sent Events." : "Reconnecting to live stream."} Every push updates charts immediately.
            </p>
          </div>
        </div>
      </div>

      {
    /* Live Endpoint Credentials */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-6 space-y-4">
        <div className="flex items-center justify-between gap-3">
          <h3 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
            Ingest Endpoint & Token
          </h3>
          <button
    type="button"
    onClick={rotateToken}
    className="inline-flex items-center gap-1.5 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-100 transition-colors"
  >
            <RefreshCw className="w-3.5 h-3.5" />
            Rotate Token
          </button>
        </div>

        {error && <p className="text-xs text-red-600 dark:text-red-400">{error}</p>}

        <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400 mb-1.5">POST Endpoint URL</div>
            <div className="flex items-center gap-2">
              <code className="flex-1 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-xs text-slate-800 dark:text-slate-200 truncate">
                {config?.ingestUrl || "Loading..."}
              </code>
              <button
    type="button"
    onClick={() => config && copyValue("url", config.ingestUrl)}
    className="p-2 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
    aria-label="Copy ingest URL"
  >
                {copiedKey === "url" ? <Check className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
              </button>
            </div>
          </div>

          <div>
            <div className="text-xs text-slate-500 dark:text-slate-400 mb-1.5">Bearer Ingest Token</div>
            <div className="flex items-center gap-2">
              <code className="flex-1 px-3 py-2 rounded-lg border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-xs text-slate-800 dark:text-slate-200 truncate">
                {config?.ingestToken || "Loading..."}
              </code>
              <button
    type="button"
    onClick={() => config && copyValue("token", config.ingestToken)}
    className="p-2 rounded-lg border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors"
    aria-label="Copy ingest token"
  >
                {copiedKey === "token" ? <Check className="w-4 h-4 text-emerald-500" /> : <Copy className="w-4 h-4" />}
              </button>
            </div>
          </div>
        </div>
      </div>

      {
    /* Collector Scripts Tabs */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3.5 border-b border-slate-200 dark:border-slate-800">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900">
            <button
    type="button"
    onClick={() => setActiveTab("devtools")}
    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${activeTab === "devtools" ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm" : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"}`}
  >
              Browser DevTools (Easiest)
            </button>
            <button
    type="button"
    onClick={() => setActiveTab("python")}
    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${activeTab === "python" ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm" : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"}`}
  >
              Python Live Watcher
            </button>
          </div>

          <div className="flex items-center gap-2">
            <button
    type="button"
    onClick={() => downloadTextFile(
      activeTab === "devtools" ? "extract_nessus.js" : "nessus_bridge.py",
      activeCode,
      activeTab === "devtools" ? "application/javascript" : "text/x-python"
    )}
    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap"
  >
              <Download className="w-3.5 h-3.5" />
              Download File
            </button>
            <button
    type="button"
    onClick={() => copyValue(`code-${activeTab}`, activeCode)}
    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900 hover:bg-slate-800 dark:hover:bg-white transition-colors whitespace-nowrap"
  >
              {copiedKey === `code-${activeTab}` ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
              {copiedKey === `code-${activeTab}` ? "Copied" : "Copy Code"}
            </button>
          </div>
        </div>

        <pre className="p-5 bg-slate-950 text-slate-200 font-mono text-xs leading-relaxed overflow-x-auto max-h-96">
          <code>{activeCode}</code>
        </pre>
      </div>

      {
    /* Live Push Event Log */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
            Recent Ingest Activity
          </h3>
          <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
            {recentEvents.length} recent events
          </span>
        </div>
        <div className="divide-y divide-slate-100 dark:divide-slate-800/80 text-xs">
          {recentEvents.length === 0 ? <div className="px-5 py-6 text-slate-500 dark:text-slate-400">
              No live pushes received during this session yet. Click &quot;Send Live Test Event&quot; or run the Kali collector.
            </div> : recentEvents.map((ev) => <div key={ev.id} className="px-5 py-3 flex items-center justify-between gap-4">
                <div className="min-w-0">
                  <span className="font-medium text-slate-900 dark:text-slate-100">{ev.message}</span>
                  <span className="mx-2 text-slate-400" aria-hidden="true">·</span>
                  <span className="text-slate-500 dark:text-slate-400">{ev.source}</span>
                </div>
                <span className="font-mono text-slate-500 dark:text-slate-400 tabular-nums shrink-0">
                  {formatRelativeTime(ev.timestamp)}
                </span>
              </div>)}
        </div>
      </div>
    </div>;
}
export {
  KaliBridgeView
};
