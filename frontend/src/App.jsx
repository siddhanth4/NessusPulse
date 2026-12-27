import { useCallback, useEffect, useState } from "react";
import { NavLink, Navigate, Route, Routes, useLocation, useNavigate } from "react-router-dom";
import { Download, Menu, Trash2, X } from "lucide-react";
import { FindingDrawer } from "./components/FindingDrawer";
import { PrintableReport } from "./components/PrintableReport";
import { ReportBuilderModal } from "./components/ReportBuilderModal";
import { AllFindingsPage } from "./pages/AllFindingsPage";
import { ConnectHubPage } from "./pages/ConnectHubPage";
import { PatchStudioPage } from "./pages/PatchStudioPage";
import { RemediationHubPage } from "./pages/RemediationHubPage";
import { ScanDiffPage } from "./pages/ScanDiffPage";
import { NAV_ITEMS, ROUTES, SECTION_TO_PATH, getPageTitle } from "./routes/routes";
import { exportFindingsCsv } from "./utils/parsers";

function triggerDownload(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}

function mergeUniqueEvents(events) {
  const seen = new Set();
  const unique = [];
  for (const ev of events) {
    if (!ev?.id || seen.has(ev.id)) continue;
    seen.add(ev.id);
    unique.push(ev);
    if (unique.length >= 15) break;
  }
  return unique;
}

function App() {
  const location = useLocation();
  const routerNavigate = useNavigate();

  const [vulnSeverityFilter, setVulnSeverityFilter] = useState("All");
  const [vulnHostFilter, setVulnHostFilter] = useState("All");
  const [vulnResetKey, setVulnResetKey] = useState(0);
  const [patchStudioFindingId, setPatchStudioFindingId] = useState(null);
  const [state, setState] = useState({
    scans: [],
    findings: [],
    timeline: [],
    lastUpdated: "",
    recentBridgeEvents: []
  });
  const [isLoading, setIsLoading] = useState(true);
  const [isBusy, setIsBusy] = useState(false);
  const [sseConnected, setSseConnected] = useState(false);
  const [selectedFindingId, setSelectedFindingId] = useState(null);
  const [reportModalOpen, setReportModalOpen] = useState(false);
  const [mobileMenuOpen, setMobileMenuOpen] = useState(false);
  const [toast, setToast] = useState(null);

  useEffect(() => {
    document.documentElement.classList.remove("dark");
    try {
      window.localStorage.removeItem("nessuspulse-theme");
    } catch {
      // Ignore storage access errors
    }
  }, []);

  const showToast = useCallback((message) => {
    setToast(message);
    window.setTimeout(() => {
      setToast((prev) => (prev === message ? null : prev));
    }, 3600);
  }, []);

  useEffect(() => {
    let es = null;
    let reconnectTimer = null;
    let cancelled = false;
    const connect = () => {
      if (cancelled) return;
      es = new EventSource("/api/stream");
      es.onopen = () => {
        if (!cancelled) setSseConnected(true);
      };
      es.addEventListener("state:init", (evt) => {
        try {
          const payload = JSON.parse(evt.data);
          setState({
            scans: payload.scans || [],
            findings: payload.findings || [],
            timeline: payload.timeline || [],
            lastUpdated: payload.lastUpdated || "",
            recentBridgeEvents: mergeUniqueEvents(payload.recentBridgeEvents || [])
          });
          setIsLoading(false);
          setSseConnected(true);
        } catch {
          setIsLoading(false);
        }
      });
      es.addEventListener("state:updated", (evt) => {
        try {
          const payload = JSON.parse(evt.data);
          setState((prev) => ({
            scans: payload.scans || prev.scans,
            findings: payload.findings || prev.findings,
            timeline: payload.timeline || prev.timeline,
            lastUpdated: payload.lastUpdated || prev.lastUpdated,
            recentBridgeEvents: payload.event
              ? mergeUniqueEvents([payload.event, ...(prev.recentBridgeEvents || [])])
              : Array.isArray(payload.recentBridgeEvents)
                ? mergeUniqueEvents(payload.recentBridgeEvents)
                : prev.recentBridgeEvents || []
          }));
          if (payload.event?.message) {
            showToast(`Live update · ${payload.event.message}`);
          }
        } catch {
          // Ignore malformed event payloads
        }
      });
      es.onerror = () => {
        if (cancelled) return;
        setSseConnected(false);
        es?.close();
        reconnectTimer = window.setTimeout(connect, 3000);
      };
    };
    connect();
    return () => {
      cancelled = true;
      es?.close();
      if (reconnectTimer !== null) window.clearTimeout(reconnectTimer);
    };
  }, [showToast]);

  const navigate = useCallback(
    (target, filterSeverity, filterHost) => {
      setMobileMenuOpen(false);
      if (target === "vulnerabilities") {
        setVulnSeverityFilter(filterSeverity ?? "All");
        setVulnHostFilter(filterHost ?? "All");
        setVulnResetKey((k) => k + 1);
      }
      const nextPath = SECTION_TO_PATH[target] || ROUTES.OVERVIEW;
      routerNavigate(nextPath);
    },
    [routerNavigate]
  );

  const openPatchStudio = useCallback(
    (findingId) => {
      setPatchStudioFindingId(findingId);
      setMobileMenuOpen(false);
      routerNavigate(ROUTES.PATCH_STUDIO);
    },
    [routerNavigate]
  );

  const selectedFinding = selectedFindingId
    ? state.findings.find((f) => f.id === selectedFindingId) || null
    : null;

  async function handleUpdateStatus(id, status) {
    setState((prev) => ({
      ...prev,
      findings: prev.findings.map((f) => (f.id === id ? { ...f, status } : f))
    }));
    try {
      const res = await fetch(`/api/findings/${encodeURIComponent(id)}`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "X-Requested-With": "NessusPulse" },
        body: JSON.stringify({ status })
      });
      if (!res.ok) showToast("Could not update finding status.");
    } catch {
      showToast("Network error while saving status.");
    }
  }

  function handlePlaybookGenerated(updated) {
    setState((prev) => ({
      ...prev,
      findings: prev.findings.map((f) => (f.id === updated.id ? updated : f))
    }));
  }

  async function handleTogglePlaybookStep(findingId, completedStepIds) {
    setState((prev) => ({
      ...prev,
      findings: prev.findings.map((f) =>
        f.id === findingId && f.playbook
          ? { ...f, playbook: { ...f.playbook, completedStepIds } }
          : f
      )
    }));
    try {
      await fetch(`/api/findings/${encodeURIComponent(findingId)}/playbook-steps`, {
        method: "PATCH",
        headers: { "Content-Type": "application/json", "X-Requested-With": "NessusPulse" },
        body: JSON.stringify({ completedStepIds })
      });
    } catch {
      showToast("Could not save step progress.");
    }
  }

  async function handleDeleteScan(scanId) {
    setIsBusy(true);
    try {
      const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}`, {
        method: "DELETE",
        headers: { "X-Requested-With": "NessusPulse" }
      });
      if (res.ok) showToast("Scan removed.");
      else showToast("Failed to delete scan.");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleSendTestEvent() {
    setIsBusy(true);
    try {
      const res = await fetch("/api/bridge/test-event", {
        method: "POST",
        headers: { "X-Requested-With": "NessusPulse" }
      });
      if (!res.ok) showToast("Live test push failed.");
    } catch {
      showToast("Network error sending test event.");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleClearSampleData() {
    setIsBusy(true);
    try {
      const res = await fetch("/api/sample/clear", {
        method: "POST",
        headers: { "X-Requested-With": "NessusPulse" }
      });
      if (res.ok) showToast("Sample data cleared. Ready for your scans.");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleRestoreSampleData() {
    setIsBusy(true);
    try {
      const res = await fetch("/api/sample/restore", {
        method: "POST",
        headers: { "X-Requested-With": "NessusPulse" }
      });
      if (res.ok) showToast("Sample VMware lab scan loaded in memory.");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleWipeSession() {
    setIsBusy(true);
    try {
      const res = await fetch("/api/store/wipe", {
        method: "POST",
        headers: { "X-Requested-With": "NessusPulse" }
      });
      if (res.ok) {
        setSelectedFindingId(null);
        setPatchStudioFindingId(null);
        setState((prev) => ({
          ...prev,
          scans: [],
          findings: [],
          timeline: [],
          recentBridgeEvents: []
        }));
        showToast("Session cleared. No data saved to disk.");
      } else {
        showToast("Could not clear session.");
      }
    } catch {
      showToast("Network error while clearing session.");
    } finally {
      setIsBusy(false);
    }
  }

  async function handleImportPayload(payload) {
    setIsBusy(true);
    try {
      const res = await fetch("/api/scans/import", {
        method: "POST",
        headers: { "Content-Type": "application/json", "X-Requested-With": "NessusPulse" },
        body: JSON.stringify(payload)
      });
      if (!res.ok) return false;
      try {
        const stateRes = await fetch("/api/state");
        if (stateRes.ok) {
          const fresh = await stateRes.json();
          setState({
            scans: fresh.scans || [],
            findings: fresh.findings || [],
            timeline: fresh.timeline || [],
            lastUpdated: fresh.lastUpdated || "",
            recentBridgeEvents: mergeUniqueEvents(fresh.recentBridgeEvents || [])
          });
        }
      } catch {
        // SSE stream will synchronize state
      }
      navigate("overview");
      window.scrollTo({ top: 0 });
      showToast(`Imported ${payload.findings.length} finding(s) into Remediation Hub.`);
      return true;
    } catch {
      return false;
    } finally {
      setIsBusy(false);
    }
  }

  function handleExportCsv(rows) {
    const csv = exportFindingsCsv(rows);
    const stamp = new Date().toISOString().slice(0, 10);
    triggerDownload(`nessuspulse-remediation-${stamp}.csv`, csv, "text/csv;charset=utf-8");
    showToast(`Exported ${rows.length} findings to CSV.`);
  }

  function handleExportJson() {
    const stamp = new Date().toISOString().slice(0, 10);
    triggerDownload(
      `nessuspulse-archive-${stamp}.json`,
      JSON.stringify(
        { exportedAt: new Date().toISOString(), scans: state.scans, findings: state.findings },
        null,
        2
      ),
      "application/json"
    );
    showToast("Exported JSON scan archive.");
  }

  const criticalHighOpenCount = state.findings.filter(
    (f) => (f.severity === "Critical" || f.severity === "High") && f.status !== "Resolved"
  ).length;
  const hasSessionData = state.scans.length > 0 || state.findings.length > 0;
  const pageTitle = getPageTitle(location.pathname);

  function isNavActive(item) {
    if (item.end) return location.pathname === item.path;
    return location.pathname.startsWith(item.matchPrefix || item.path);
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900">
      <div className="flex min-h-screen no-print">
        {/* Desktop Sidebar */}
        <aside className="hidden lg:flex lg:flex-col lg:w-60 lg:shrink-0 border-r border-slate-200 bg-white sticky top-0 h-screen">
          <div className="h-16 flex items-center px-6 border-b border-[#009477] bg-[#00AA8A]">
            <NavLink
              to={ROUTES.OVERVIEW}
              className="font-display text-lg font-bold tracking-tight text-white whitespace-nowrap"
            >
              NessusPulse
            </NavLink>
          </div>

          <nav className="flex-1 px-3 py-4 space-y-1">
            {NAV_ITEMS.map((item) => {
              const Icon = item.icon;
              const active = isNavActive(item);
              return (
                <NavLink
                  key={item.id}
                  to={item.path}
                  end={item.end}
                  onClick={() => {
                    if (item.id === "vulnerabilities") {
                      setVulnSeverityFilter("All");
                      setVulnHostFilter("All");
                      setVulnResetKey((k) => k + 1);
                    }
                  }}
                  className={`w-full flex items-center justify-between gap-3 px-3 py-2.5 text-sm font-medium rounded-lg transition-colors whitespace-nowrap ${
                    active
                      ? "bg-slate-100 text-slate-900"
                      : "text-slate-600 hover:text-slate-900 hover:bg-slate-50"
                  }`}
                >
                  <span className="flex items-center gap-3">
                    <Icon className={`w-4 h-4 ${active ? "text-red-600" : ""}`} />
                    {item.label}
                  </span>
                  {item.id === "patch-studio" && criticalHighOpenCount > 0 && (
                    <span className="font-mono text-xs tabular-nums text-red-600">
                      {criticalHighOpenCount}
                    </span>
                  )}
                </NavLink>
              );
            })}
          </nav>

          <div className="px-4 py-4 border-t border-slate-200 space-y-2.5">
            <div className="space-y-1 px-1">
              <div className="flex items-center justify-between text-xs text-slate-500">
                <span className="inline-flex items-center gap-2">
                  <span
                    className={`h-2 w-2 rounded-full ${sseConnected ? "bg-emerald-500" : "bg-amber-500"}`}
                    aria-hidden="true"
                  />
                  {sseConnected ? "Live stream ready" : "Reconnecting"}
                </span>
              </div>
              <p className="text-[11px] text-slate-400 pl-4">
                In-memory session · clears on stop
              </p>
            </div>

            <button
              type="button"
              onClick={handleWipeSession}
              disabled={isBusy || !hasSessionData}
              className="w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 text-slate-700 hover:bg-red-50 hover:text-red-700 hover:border-red-200 transition-colors disabled:opacity-40 disabled:hover:bg-transparent disabled:hover:text-slate-700 disabled:hover:border-slate-200"
            >
              <Trash2 className="w-3.5 h-3.5" />
              Clear Session
            </button>
          </div>
        </aside>

        {/* Mobile Drawer */}
        {mobileMenuOpen && (
          <div className="fixed inset-0 z-40 lg:hidden flex">
            <div
              className="fixed inset-0 bg-slate-950/60"
              onClick={() => setMobileMenuOpen(false)}
              aria-hidden="true"
            />
            <aside className="relative z-10 w-64 max-w-[80vw] bg-white border-r border-slate-200 flex flex-col h-full">
              <div className="h-16 flex items-center justify-between px-5 border-b border-[#009477] bg-[#00AA8A] text-white">
                <NavLink
                  to={ROUTES.OVERVIEW}
                  onClick={() => setMobileMenuOpen(false)}
                  className="font-display text-lg font-bold text-white"
                >
                  NessusPulse
                </NavLink>
                <button
                  type="button"
                  onClick={() => setMobileMenuOpen(false)}
                  aria-label="Close menu"
                  className="p-2 rounded-lg text-white hover:bg-white/15 transition-colors"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
              <nav className="flex-1 px-3 py-4 space-y-1">
                {NAV_ITEMS.map((item) => {
                  const Icon = item.icon;
                  const active = isNavActive(item);
                  return (
                    <NavLink
                      key={item.id}
                      to={item.path}
                      end={item.end}
                      onClick={() => {
                        setMobileMenuOpen(false);
                        if (item.id === "vulnerabilities") {
                          setVulnSeverityFilter("All");
                          setVulnHostFilter("All");
                          setVulnResetKey((k) => k + 1);
                        }
                      }}
                      className={`w-full flex items-center gap-3 px-3 py-2.5 text-sm font-medium rounded-lg ${
                        active ? "bg-slate-100 text-slate-900" : "text-slate-600"
                      }`}
                    >
                      <Icon className="w-4 h-4" />
                      {item.label}
                    </NavLink>
                  );
                })}
              </nav>
              <div className="px-4 py-4 border-t border-slate-200 space-y-2.5">
                <p className="text-[11px] text-slate-400 px-1">
                  In-memory session · clears on stop
                </p>
                <button
                  type="button"
                  onClick={() => {
                    handleWipeSession();
                    setMobileMenuOpen(false);
                  }}
                  disabled={isBusy || !hasSessionData}
                  className="w-full flex items-center gap-2.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-200 text-slate-700 disabled:opacity-40"
                >
                  <Trash2 className="w-3.5 h-3.5" />
                  Clear Session
                </button>
              </div>
            </aside>
          </div>
        )}

        {/* Right Main Area */}
        <div className="flex-1 min-w-0 flex flex-col">
          <header className="h-16 sticky top-0 z-30 flex items-center justify-between gap-4 px-5 lg:px-8 border-b border-[#009477] bg-[#00AA8A] text-white">
            <div className="flex items-center gap-3 min-w-0">
              <button
                type="button"
                onClick={() => setMobileMenuOpen(true)}
                aria-label="Open menu"
                className="lg:hidden p-2 -ml-2 rounded-lg text-white hover:bg-white/15 transition-colors"
              >
                <Menu className="w-5 h-5" />
              </button>
              <div className="flex items-center gap-2 text-sm min-w-0">
                <span className="hidden sm:inline text-white/80 whitespace-nowrap">
                  Post-Scan Remediation
                </span>
                <span className="hidden sm:inline text-white/60" aria-hidden="true">
                  /
                </span>
                <h1 className="font-display text-base font-semibold text-white truncate">
                  {pageTitle}
                </h1>
              </div>
            </div>

            <div className="flex items-center gap-2.5 shrink-0">
              <button
                type="button"
                onClick={() => setReportModalOpen(true)}
                disabled={state.findings.length === 0}
                className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-white/40 bg-white/15 text-white hover:bg-white/25 transition-colors whitespace-nowrap shrink-0 disabled:opacity-50"
              >
                <Download className="w-3.5 h-3.5" />
                Export Report
              </button>
            </div>
          </header>

          <main className="flex-1 w-full max-w-[1440px] mx-auto px-5 lg:px-8 py-6">
            {isLoading ? (
              <div className="space-y-6 animate-pulse">
                <div className="h-28 rounded-xl bg-slate-200/70" />
                <div className="h-80 rounded-xl bg-slate-200/70" />
              </div>
            ) : (
              <Routes>
                <Route
                  path={ROUTES.OVERVIEW}
                  element={
                    <RemediationHubPage
                      scans={state.scans}
                      findings={state.findings}
                      isDark={false}
                      onSelectFinding={(f) => setSelectedFindingId(f.id)}
                      onOpenPatchStudio={openPatchStudio}
                      onNavigate={navigate}
                      onSendTestEvent={handleSendTestEvent}
                      onClearSampleData={handleClearSampleData}
                      onRestoreSampleData={handleRestoreSampleData}
                      isBusy={isBusy}
                    />
                  }
                />
                <Route
                  path={ROUTES.PATCH_STUDIO}
                  element={
                    <PatchStudioPage
                      findings={state.findings}
                      scans={state.scans}
                      selectedFindingId={patchStudioFindingId}
                      onSelectFindingId={setPatchStudioFindingId}
                      onPlaybookGenerated={handlePlaybookGenerated}
                      onUpdateStatus={handleUpdateStatus}
                      onToggleStep={handleTogglePlaybookStep}
                      onNotify={showToast}
                    />
                  }
                />
                <Route
                  path={ROUTES.SCAN_DIFF}
                  element={
                    <ScanDiffPage
                      scans={state.scans}
                      findings={state.findings}
                      isDark={false}
                      onOpenInPatchStudio={openPatchStudio}
                    />
                  }
                />
                <Route
                  path={ROUTES.VULNERABILITIES}
                  element={
                    <AllFindingsPage
                      key={vulnResetKey}
                      findings={state.findings}
                      scans={state.scans}
                      initialSeverity={vulnSeverityFilter}
                      initialHost={vulnHostFilter}
                      onSelectFinding={(f) => setSelectedFindingId(f.id)}
                      onExportCsv={handleExportCsv}
                    />
                  }
                />
                <Route
                  path={`${ROUTES.CONNECT}/*`}
                  element={
                    <ConnectHubPage
                      scans={state.scans}
                      findings={state.findings}
                      recentEvents={state.recentBridgeEvents || []}
                      sseConnected={sseConnected}
                      isBusy={isBusy}
                      onNavigate={navigate}
                      onDeleteScan={handleDeleteScan}
                      onSendTestEvent={handleSendTestEvent}
                      onImportPayload={handleImportPayload}
                    />
                  }
                />
                <Route path="*" element={<Navigate to={ROUTES.OVERVIEW} replace />} />
              </Routes>
            )}
          </main>
        </div>
      </div>

      <FindingDrawer
        finding={selectedFinding}
        onClose={() => setSelectedFindingId(null)}
        onUpdateStatus={handleUpdateStatus}
        onOpenPatchStudio={openPatchStudio}
      />

      <ReportBuilderModal
        open={reportModalOpen}
        onClose={() => setReportModalOpen(false)}
        scans={state.scans}
        findings={state.findings}
        onExportCsv={handleExportCsv}
        onExportJson={handleExportJson}
        onNotify={showToast}
      />

      {toast && (
        <div
          role="status"
          className="fixed bottom-5 right-5 z-50 no-print px-4 py-2.5 rounded-lg border border-slate-300 bg-white text-xs font-medium text-slate-900 shadow-lg"
        >
          {toast}
        </div>
      )}

      <PrintableReport scans={state.scans} findings={state.findings} />
    </div>
  );
}

export default App;
