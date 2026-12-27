import { Fragment, useMemo, useState } from "react";
import {
  Bar,
  BarChart,
  CartesianGrid,
  Cell,
  ResponsiveContainer,
  Tooltip,
  XAxis,
  YAxis
} from "recharts";
import { FileText, Radio, Trash2, Wrench } from "lucide-react";
import {
  SEVERITY_ORDER
} from "../types/nessus";
import { SeverityIndicator, StatusLabel } from "./SeverityIndicator";
function OverviewView({
  scans,
  findings,
  isDark,
  onSelectFinding,
  onOpenPatchStudio,
  onNavigate,
  onSendTestEvent,
  onClearSampleData,
  onRestoreSampleData,
  isBusy
}) {
  const hasSampleData = scans.some((s) => s.isSample);
  const [selectedScanId, setSelectedScanId] = useState("All");
  const activeScanId = selectedScanId === "All" || scans.some((s) => s.id === selectedScanId) ? selectedScanId : "All";
  const scanStats = useMemo(() => {
    return scans.map((scan) => {
      const scanFindings = findings.filter((f) => f.scanId === scan.id);
      let critical = 0;
      let high = 0;
      let medium = 0;
      let low = 0;
      let info = 0;
      let openCvss = 0;
      let resolved = 0;
      for (const f of scanFindings) {
        if (f.severity === "Critical") critical += 1;
        else if (f.severity === "High") high += 1;
        else if (f.severity === "Medium") medium += 1;
        else if (f.severity === "Low") low += 1;
        else info += 1;
        if (f.status === "Resolved") resolved += 1;
        else openCvss += f.cvssScore;
      }
      return {
        scan,
        total: scanFindings.length,
        critical,
        high,
        medium,
        low,
        info,
        openCvss: Number(openCvss.toFixed(1)),
        resolved
      };
    });
  }, [scans, findings]);
  const activeScan = scans.find((s) => s.id === activeScanId) || null;
  const scopedFindings = useMemo(() => {
    if (activeScanId === "All") return findings;
    return findings.filter((f) => f.scanId === activeScanId);
  }, [findings, activeScanId]);
  const analysis = useMemo(() => {
    const openFindings = scopedFindings.filter((f) => f.status !== "Resolved");
    const resolvedFindings = scopedFindings.filter((f) => f.status === "Resolved");
    const totalOpenCvss = openFindings.reduce((s, f) => s + f.cvssScore, 0);
    const criticalHighOpen = openFindings.filter(
      (f) => f.severity === "Critical" || f.severity === "High"
    );
    const playbooksReady = scopedFindings.filter((f) => Boolean(f.playbook)).length;
    const exploitableOpen = openFindings.filter((f) => f.exploitAvailable).length;
    const critWeight = openFindings.filter((f) => f.severity === "Critical").reduce((s, f) => s + f.cvssScore, 0);
    const highWeight = openFindings.filter((f) => f.severity === "High").reduce((s, f) => s + f.cvssScore, 0);
    const projection = [
      { stage: "Current Open", risk: Number(totalOpenCvss.toFixed(1)), color: "#DC2626" },
      {
        stage: "Critical Fixed",
        risk: Number(Math.max(0, totalOpenCvss - critWeight).toFixed(1)),
        color: "#D97706"
      },
      {
        stage: "Crit + High Fixed",
        risk: Number(Math.max(0, totalOpenCvss - critWeight - highWeight).toFixed(1)),
        color: "#16A34A"
      }
    ];
    const sortUrgent = (list) => [...list].sort((a, b) => {
      const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (diff !== 0) return diff;
      return b.cvssScore - a.cvssScore;
    });
    const scansToShow = activeScan ? [activeScan] : scans;
    const groupedQueue = scansToShow.map((scan) => {
      const items = sortUrgent(
        criticalHighOpen.filter((f) => f.scanId === scan.id)
      );
      return { scan, items };
    }).filter((g) => g.items.length > 0);
    const totalQueueItems = groupedQueue.reduce((sum, g) => sum + g.items.length, 0);
    return {
      totalOpenCvss: Number(totalOpenCvss.toFixed(1)),
      criticalHighOpenCount: criticalHighOpen.length,
      resolvedCount: resolvedFindings.length,
      playbooksReady,
      exploitableOpen,
      projection,
      groupedQueue,
      totalQueueItems
    };
  }, [scopedFindings, scans, activeScan]);
  const axisColor = isDark ? "#94A3B8" : "#64748B";
  const gridColor = isDark ? "#1E293B" : "#E2E8F0";
  const tooltipStyle = {
    backgroundColor: isDark ? "#0F172A" : "#FFFFFF",
    border: `1px solid ${isDark ? "#334155" : "#CBD5E1"}`,
    borderRadius: "8px",
    fontSize: "12px",
    color: isDark ? "#F1F5F9" : "#0F172A"
  };
  if (findings.length === 0) {
    return <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-12 text-center">
        <h2 className="font-display text-2xl font-semibold text-slate-900 dark:text-slate-100">
          Clean session ready for your Nessus scan
        </h2>
        <p className="mt-2 max-w-lg mx-auto text-sm text-slate-600 dark:text-slate-400">
          Nothing is saved to disk. Upload a Nessus JSON/CSV/XML log or push live scans from your Kali VM bridge while the app is running—all data clears automatically when you stop the app.
        </p>
        <div className="mt-6 flex flex-wrap items-center justify-center gap-3">
          <button
      type="button"
      onClick={() => onNavigate("connect")}
      className="px-4 py-2 text-sm font-medium rounded-lg bg-red-600 text-white hover:bg-red-700 transition-colors whitespace-nowrap"
    >
            Import Scan / Kali Bridge
          </button>
          <button
      type="button"
      onClick={onRestoreSampleData}
      disabled={isBusy}
      className="px-4 py-2 text-sm font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap disabled:opacity-50"
    >
            Load Sample Lab Scan
          </button>
        </div>
      </div>;
  }
  return <div className="space-y-6">
      {hasSampleData && <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] px-5 py-3.5">
          <div className="text-sm text-slate-600 dark:text-slate-300">
            <span className="font-semibold text-slate-900 dark:text-slate-100">Sample Lab Data Loaded</span>
            <span className="mx-2 text-slate-400" aria-hidden="true">·</span>
            <span>Try generating a Patch Playbook below or clear sample data before importing your real scan.</span>
          </div>
          <div className="flex items-center gap-3 shrink-0">
            <button
    type="button"
    onClick={onSendTestEvent}
    disabled={isBusy}
    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap disabled:opacity-50"
  >
              <Radio className="w-3.5 h-3.5 text-red-500" />
              Test Live Push
            </button>
            <button
    type="button"
    onClick={onClearSampleData}
    disabled={isBusy}
    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg text-slate-600 dark:text-slate-400 hover:text-red-600 dark:hover:text-red-400 transition-colors whitespace-nowrap disabled:opacity-50"
  >
              <Trash2 className="w-3.5 h-3.5" />
              Clear Sample
            </button>
          </div>
        </div>}

      {
    /* Scan / File Selector — isolates every imported file cleanly */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-4 space-y-3">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div>
            <h2 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100">
              Imported Scan Files ({scans.length})
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Select a specific scan file to isolate its vulnerabilities, metrics, and remediation queue.
            </p>
          </div>
          {activeScan && <button
    type="button"
    onClick={() => setSelectedScanId("All")}
    className="text-xs font-medium text-[#008269] hover:underline whitespace-nowrap"
  >
              Show All Scan Files
            </button>}
        </div>

        <div className="flex flex-wrap gap-2">
          <button
    type="button"
    onClick={() => setSelectedScanId("All")}
    className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${activeScanId === "All" ? "border-[#00AA8A] bg-[#00AA8A]/10 text-[#00755F]" : "border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"}`}
  >
            <span>All Scans</span>
            <span className="font-mono tabular-nums opacity-75">{findings.length}</span>
          </button>

          {scanStats.map(({ scan, total, critical, high }) => {
    const selected = activeScanId === scan.id;
    return <button
      key={scan.id}
      type="button"
      onClick={() => setSelectedScanId(scan.id)}
      className={`inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border transition-colors ${selected ? "border-[#00AA8A] bg-[#00AA8A]/10 text-[#00755F]" : "border-slate-200 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800"}`}
    >
                <FileText className="w-3.5 h-3.5 shrink-0 opacity-75" />
                <span className="font-semibold truncate max-w-[200px]">{scan.name}</span>
                <span className="font-mono tabular-nums text-[11px] opacity-75">{total}</span>
                {(critical > 0 || high > 0) && <span className="font-mono tabular-nums text-[11px] text-red-600 dark:text-red-400">
                    ({critical}C/{high}H)
                  </span>}
              </button>;
  })}
        </div>
      </div>

      {
    /* Remediation-First KPI Strip (scoped to selected scan file or All Scans) */
  }
      <div className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] divide-y lg:divide-y-0 lg:divide-x divide-slate-200 dark:divide-slate-800 overflow-hidden">
        <div className="p-5">
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">
            Cumulative Open Risk
          </div>
          <div className="mt-2 flex items-baseline gap-2.5">
            <span className="font-mono text-3xl font-semibold tabular-nums text-red-600 dark:text-red-400">
              {analysis.totalOpenCvss.toFixed(1)}
            </span>
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400 truncate">
            {activeScan ? `In ${activeScan.name}` : "Across all imported files"}
          </div>
        </div>

        <button
    type="button"
    onClick={() => onNavigate("patch-studio")}
    className="text-left p-5 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
  >
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Patches Needed (Crit + High)</div>
          <div className="mt-2 flex items-baseline gap-2.5">
            <span className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {analysis.criticalHighOpenCount}
            </span>
            <span className="text-xs text-orange-600 dark:text-orange-400 tabular-nums">
              {analysis.exploitableOpen} exploitable
            </span>
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Click to launch Patch Studio
          </div>
        </button>

        <button
    type="button"
    onClick={() => onNavigate("patch-studio")}
    className="text-left p-5 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
  >
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Patch Playbooks Ready</div>
          <div className="mt-2 flex items-baseline gap-2.5">
            <span className="font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {analysis.playbooksReady}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400">generated</span>
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Steps, workarounds &amp; scripts
          </div>
        </button>

        <button
    type="button"
    onClick={() => onNavigate("diff")}
    className="text-left p-5 hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors"
  >
          <div className="text-xs font-medium text-slate-500 dark:text-slate-400">Patched / Resolved</div>
          <div className="mt-2 flex items-baseline gap-2.5">
            <span className="font-mono text-3xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
              {analysis.resolvedCount}
            </span>
            <span className="text-xs text-slate-500 dark:text-slate-400 tabular-nums">
              of {scopedFindings.length} total
            </span>
          </div>
          <div className="mt-1.5 text-xs text-slate-500 dark:text-slate-400">
            Verify with Scan Diff
          </div>
        </button>
      </div>

      {
    /* Scan File Breakdown Table + Risk Reduction Projection Chart */
  }
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6">
        <div className="xl:col-span-7 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
          <div className="px-5 py-4 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-3">
            <div>
              <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                Breakdown by Exported Scan File
              </h2>
              <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                Each imported file is tracked separately so findings from different scans never mix
              </p>
            </div>
          </div>
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse text-xs">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5 font-medium">Scan / File Name</th>
                  <th className="py-2.5 px-3 font-medium">Target</th>
                  <th className="py-2.5 px-2 text-right font-medium text-red-600">Crit</th>
                  <th className="py-2.5 px-2 text-right font-medium text-orange-600">High</th>
                  <th className="py-2.5 px-2 text-right font-medium text-amber-600">Med</th>
                  <th className="py-2.5 px-2 text-right font-medium text-blue-600">Low</th>
                  <th className="py-2.5 px-2 text-right font-medium">Info</th>
                  <th className="py-2.5 px-5 text-right font-medium">Total</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
                {scanStats.map((row) => {
    const isActive = activeScanId === row.scan.id;
    return <tr
      key={row.scan.id}
      onClick={() => setSelectedScanId(isActive ? "All" : row.scan.id)}
      className={`cursor-pointer transition-colors ${isActive ? "bg-[#00AA8A]/10" : "hover:bg-slate-50 dark:hover:bg-slate-800/40"}`}
    >
                      <td className="py-3 px-5">
                        <div className="font-semibold text-slate-900 dark:text-slate-100">
                          {row.scan.name}
                        </div>
                        <div className="text-[11px] text-slate-500 mt-0.5 tabular-nums">
                          {new Date(row.scan.completedAt).toLocaleString()}
                        </div>
                      </td>
                      <td className="py-3 px-3 font-mono text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {row.scan.target}
                      </td>
                      <td className="py-3 px-2 text-right font-mono tabular-nums font-semibold text-red-600">{row.critical}</td>
                      <td className="py-3 px-2 text-right font-mono tabular-nums font-semibold text-orange-600">{row.high}</td>
                      <td className="py-3 px-2 text-right font-mono tabular-nums text-amber-600">{row.medium}</td>
                      <td className="py-3 px-2 text-right font-mono tabular-nums text-blue-600">{row.low}</td>
                      <td className="py-3 px-2 text-right font-mono tabular-nums text-slate-500">{row.info}</td>
                      <td className="py-3 px-5 text-right font-mono tabular-nums font-semibold text-slate-900 dark:text-slate-100">
                        {row.total}
                      </td>
                    </tr>;
  })}
              </tbody>
            </table>
          </div>
        </div>

        <div className="xl:col-span-5 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-5 flex flex-col">
          <div className="mb-4">
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Risk Reduction Projection
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              {activeScan ? `Expected CVSS drop for ${activeScan.name}` : "Expected CVSS exposure as Critical & High findings are fixed"}
            </p>
          </div>
          <div className="h-56 w-full flex-1">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={analysis.projection} margin={{ top: 8, right: 8, left: -16, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} vertical={false} />
                <XAxis dataKey="stage" tick={{ fill: axisColor, fontSize: 11 }} axisLine={false} tickLine={false} />
                <YAxis tick={{ fill: axisColor, fontSize: 11, fontFamily: "JetBrains Mono" }} axisLine={false} tickLine={false} />
                <Tooltip contentStyle={tooltipStyle} />
                <Bar dataKey="risk" name="Open CVSS Risk" radius={[4, 4, 0, 0]}>
                  {analysis.projection.map((p) => <Cell key={p.stage} fill={p.color} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {
    /* Actionable Critical & High Remediation Queue — Strictly Grouped by Scan File */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
        <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-4 border-b border-slate-200 dark:border-slate-800">
          <div>
            <h2 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
              Immediate Remediation Queue (Critical &amp; High)
              {activeScan ? ` \u2014 ${activeScan.name}` : ""}
            </h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              Grouped clearly by source scan file. Click any finding for its exact Nessus description or launch Patch Studio.
            </p>
          </div>
          <button
    type="button"
    onClick={() => onNavigate("patch-studio")}
    className="text-xs font-medium text-red-600 dark:text-red-400 hover:underline whitespace-nowrap"
  >
            Open Patch Studio
          </button>
        </div>

        {analysis.totalQueueItems === 0 ? <div className="p-8 text-center text-sm text-slate-500 dark:text-slate-400">
            No open Critical or High vulnerabilities in {activeScan ? activeScan.name : "the current session"}. Click{" "}
            <button
    type="button"
    onClick={() => onNavigate("vulnerabilities")}
    className="text-[#008269] font-medium hover:underline"
  >
              All Findings
            </button>{" "}
            to review Medium, Low, and Info items.
          </div> : <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-2.5 px-5">Severity</th>
                  <th className="py-2.5 px-3">Vulnerability</th>
                  <th className="py-2.5 px-3">Host</th>
                  <th className="py-2.5 px-3 text-right">CVSS</th>
                  <th className="py-2.5 px-3">Status</th>
                  <th className="py-2.5 px-5 text-right">Patch Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {analysis.groupedQueue.map(({ scan, items }) => <Fragment key={`group-${scan.id}`}>
                    <tr className="bg-slate-50 dark:bg-slate-900/60 border-y border-slate-200 dark:border-slate-800">
                      <td colSpan={6} className="py-2 px-5 text-xs">
                        <div className="flex flex-wrap items-center justify-between gap-2">
                          <span className="inline-flex items-center gap-2 font-semibold text-slate-900 dark:text-slate-100">
                            <FileText className="w-3.5 h-3.5 text-[#008269]" />
                            {scan.name}
                          </span>
                          <span className="text-slate-500 dark:text-slate-400 font-mono text-[11px] tabular-nums">
                            {scan.target} · {items.length} open Critical/High finding{items.length === 1 ? "" : "s"}
                          </span>
                        </div>
                      </td>
                    </tr>
                    {items.map((item) => <tr
    key={item.id}
    onClick={() => onSelectFinding(item)}
    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
  >
                        <td className="py-3 px-5 whitespace-nowrap">
                          <SeverityIndicator severity={item.severity} />
                        </td>
                        <td className="py-3 px-3 max-w-md">
                          <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                            {item.pluginName}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                            {item.family}
                            {item.cves[0] ? ` \xB7 ${item.cves[0]}` : ""}
                          </div>
                        </td>
                        <td className="py-3 px-3 font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums whitespace-nowrap">
                          {item.host}{item.port > 0 ? `:${item.port}` : ""}
                        </td>
                        <td className="py-3 px-3 text-right font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                          {item.cvssScore.toFixed(1)}
                        </td>
                        <td className="py-3 px-3 whitespace-nowrap">
                          <StatusLabel status={item.status} />
                        </td>
                        <td className="py-3 px-5 text-right whitespace-nowrap">
                          <button
    type="button"
    onClick={(e) => {
      e.stopPropagation();
      onOpenPatchStudio(item.id);
    }}
    className={`inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg transition-colors whitespace-nowrap ${item.playbook ? "border border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/30" : "bg-red-600 text-white hover:bg-red-700"}`}
  >
                            <Wrench className="w-3 h-3" />
                            {item.playbook ? "View Playbook" : "Generate Patch"}
                          </button>
                        </td>
                      </tr>)}
                  </Fragment>)}
              </tbody>
            </table>
          </div>}
      </div>
    </div>;
}
export {
  OverviewView
};
