import { useMemo, useState } from "react";
import { ArrowDown, ArrowUp, Download, Search, X } from "lucide-react";
import {
  SEVERITY_ORDER
} from "../types/nessus";
import { formatRelativeTime, SeverityIndicator, StatusLabel } from "./SeverityIndicator";
const SEVERITY_TABS = ["All", "Critical", "High", "Medium", "Low", "Info"];
function VulnerabilitiesView({
  findings,
  scans,
  initialSeverity,
  initialHost,
  onSelectFinding,
  onExportCsv
}) {
  const [search, setSearch] = useState("");
  const [severityFilter, setSeverityFilter] = useState(initialSeverity);
  const [statusFilter, setStatusFilter] = useState("All");
  const [hostFilter, setHostFilter] = useState(initialHost || "All");
  const [scanFilter, setScanFilter] = useState("All");
  const [exploitOnly, setExploitOnly] = useState(false);
  const [sortKey, setSortKey] = useState("severity");
  const [sortDir, setSortDir] = useState("desc");
  const hosts = useMemo(
    () => Array.from(new Set(findings.map((f) => f.host))).sort(),
    [findings]
  );
  const severityCounts = useMemo(() => {
    const map = { All: findings.length, Critical: 0, High: 0, Medium: 0, Low: 0, Info: 0 };
    for (const f of findings) map[f.severity] += 1;
    return map;
  }, [findings]);
  const filtered = useMemo(() => {
    const q = search.trim().toLowerCase();
    const rows = findings.filter((f) => {
      if (severityFilter !== "All" && f.severity !== severityFilter) return false;
      if (statusFilter !== "All" && f.status !== statusFilter) return false;
      if (hostFilter !== "All" && f.host !== hostFilter) return false;
      if (scanFilter !== "All" && f.scanId !== scanFilter) return false;
      if (exploitOnly && !f.exploitAvailable) return false;
      if (!q) return true;
      return f.pluginName.toLowerCase().includes(q) || f.pluginId.toLowerCase().includes(q) || f.host.toLowerCase().includes(q) || (f.hostname || "").toLowerCase().includes(q) || f.family.toLowerCase().includes(q) || f.cves.some((c) => c.toLowerCase().includes(q));
    });
    rows.sort((a, b) => {
      let cmp = 0;
      if (sortKey === "severity") {
        cmp = SEVERITY_ORDER[a.severity] - SEVERITY_ORDER[b.severity];
        if (cmp === 0) cmp = a.cvssScore - b.cvssScore;
      } else if (sortKey === "cvssScore") {
        cmp = a.cvssScore - b.cvssScore;
      } else if (sortKey === "host") {
        cmp = a.host.localeCompare(b.host);
      } else if (sortKey === "pluginName") {
        cmp = a.pluginName.localeCompare(b.pluginName);
      } else if (sortKey === "lastSeen") {
        cmp = Date.parse(a.lastSeen) - Date.parse(b.lastSeen);
      }
      return sortDir === "desc" ? -cmp : cmp;
    });
    return rows;
  }, [findings, search, severityFilter, statusFilter, hostFilter, scanFilter, exploitOnly, sortKey, sortDir]);
  function toggleSort(key) {
    if (sortKey === key) {
      setSortDir((d) => d === "desc" ? "asc" : "desc");
    } else {
      setSortKey(key);
      setSortDir(key === "host" || key === "pluginName" ? "asc" : "desc");
    }
  }
  function clearFilters() {
    setSearch("");
    setSeverityFilter("All");
    setStatusFilter("All");
    setHostFilter("All");
    setScanFilter("All");
    setExploitOnly(false);
  }
  const hasActiveFilter = search !== "" || severityFilter !== "All" || statusFilter !== "All" || hostFilter !== "All" || scanFilter !== "All" || exploitOnly;
  const SortArrow = ({ col }) => sortKey === col ? sortDir === "desc" ? <ArrowDown className="w-3 h-3 inline ml-1" /> : <ArrowUp className="w-3 h-3 inline ml-1" /> : null;
  return <div className="space-y-5">
      {
    /* Toolbar */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-4 space-y-4">
        <div className="flex flex-col lg:flex-row lg:items-center lg:justify-between gap-3">
          {
    /* Interactive Severity Segmented Control */
  }
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 overflow-x-auto">
            {SEVERITY_TABS.map((sev) => {
    const active = severityFilter === sev;
    return <button
      key={sev}
      type="button"
      onClick={() => setSeverityFilter(sev)}
      className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap shrink-0 tabular-nums ${active ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm" : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"}`}
    >
                  {sev} <span className="ml-1 opacity-65">{severityCounts[sev] ?? 0}</span>
                </button>;
  })}
          </div>

          <button
    type="button"
    onClick={() => onExportCsv(filtered)}
    disabled={filtered.length === 0}
    className="inline-flex items-center justify-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap disabled:opacity-50"
  >
            <Download className="w-3.5 h-3.5" />
            Export Filtered CSV ({filtered.length})
          </button>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-12 gap-3 items-center">
          <div className="relative md:col-span-5">
            <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2 pointer-events-none" />
            <input
    type="text"
    value={search}
    onChange={(e) => setSearch(e.target.value)}
    placeholder="Search plugin, CVE, host IP, or family..."
    className="w-full pl-9 pr-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-red-500/40 focus:border-red-500"
  />
          </div>

          <div className="md:col-span-2">
            <select
    value={hostFilter}
    onChange={(e) => setHostFilter(e.target.value)}
    aria-label="Filter by host"
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-red-500/40"
  >
              <option value="All">All hosts ({hosts.length})</option>
              {hosts.map((h) => <option key={h} value={h}>
                  {h}
                </option>)}
            </select>
          </div>

          <div className="md:col-span-2">
            <select
    value={statusFilter}
    onChange={(e) => setStatusFilter(e.target.value)}
    aria-label="Filter by status"
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-red-500/40"
  >
              <option value="All">All statuses</option>
              <option value="Open">Open</option>
              <option value="In Progress">In Progress</option>
              <option value="Resolved">Resolved</option>
              <option value="Accepted">Accepted</option>
            </select>
          </div>

          <div className="md:col-span-2">
            <select
    value={scanFilter}
    onChange={(e) => setScanFilter(e.target.value)}
    aria-label="Filter by scan"
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-red-500/40"
  >
              <option value="All">All scans ({scans.length})</option>
              {scans.map((s) => <option key={s.id} value={s.id}>
                  {s.name}
                </option>)}
            </select>
          </div>

          <div className="md:col-span-1 flex items-center justify-end">
            <button
    type="button"
    onClick={() => setExploitOnly((v) => !v)}
    className={`w-full px-2.5 py-2 text-xs font-medium rounded-lg border transition-colors whitespace-nowrap ${exploitOnly ? "bg-red-600 border-red-600 text-white" : "border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800"}`}
  >
              Exploit
            </button>
          </div>
        </div>

        {hasActiveFilter && <div className="flex items-center justify-between text-xs text-slate-500 dark:text-slate-400">
            <span className="tabular-nums">
              Showing {filtered.length} of {findings.length} findings
            </span>
            <button
    type="button"
    onClick={clearFilters}
    className="inline-flex items-center gap-1 font-medium text-slate-700 dark:text-slate-300 hover:text-red-600 dark:hover:text-red-400"
  >
              <X className="w-3 h-3" />
              Clear filters
            </button>
          </div>}
      </div>

      {
    /* Findings Table */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-3 px-5 cursor-pointer select-none whitespace-nowrap" onClick={() => toggleSort("severity")}>
                  Severity <SortArrow col="severity" />
                </th>
                <th className="py-3 px-3 cursor-pointer select-none text-right whitespace-nowrap" onClick={() => toggleSort("cvssScore")}>
                  CVSS <SortArrow col="cvssScore" />
                </th>
                <th className="py-3 px-3 cursor-pointer select-none" onClick={() => toggleSort("pluginName")}>
                  Vulnerability <SortArrow col="pluginName" />
                </th>
                <th className="py-3 px-3 cursor-pointer select-none whitespace-nowrap" onClick={() => toggleSort("host")}>
                  Host & Port <SortArrow col="host" />
                </th>
                <th className="py-3 px-3 whitespace-nowrap">CVE</th>
                <th className="py-3 px-3 whitespace-nowrap">Status</th>
                <th className="py-3 px-5 cursor-pointer select-none text-right whitespace-nowrap" onClick={() => toggleSort("lastSeen")}>
                  Updated <SortArrow col="lastSeen" />
                </th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
              {filtered.length === 0 ? <tr>
                  <td colSpan={7} className="py-12 px-5 text-center text-sm text-slate-500 dark:text-slate-400">
                    No findings match the current filters.
                  </td>
                </tr> : filtered.map((item) => <tr
    key={item.id}
    onClick={() => onSelectFinding(item)}
    className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
  >
                    <td className="py-3 px-5 whitespace-nowrap">
                      <SeverityIndicator severity={item.severity} />
                    </td>
                    <td className="py-3 px-3 text-right font-mono text-xs font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                      {item.cvssScore.toFixed(1)}
                    </td>
                    <td className="py-3 px-3 max-w-md">
                      <div className="font-medium text-slate-900 dark:text-slate-100 truncate">
                        {item.pluginName}
                      </div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5 truncate">
                        {item.family}
                        <span className="mx-1.5" aria-hidden="true">·</span>
                        <span className="font-mono tabular-nums">ID {item.pluginId}</span>
                        {item.exploitAvailable && <>
                            <span className="mx-1.5" aria-hidden="true">·</span>
                            <span className="text-red-600 dark:text-red-400 font-medium">Exploit available</span>
                          </>}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs tabular-nums text-slate-700 dark:text-slate-300 whitespace-nowrap">
                      <div>
                        {item.host}
                        {item.port > 0 ? `:${item.port}` : ""}
                      </div>
                      {item.hostname && <div className="text-slate-500 dark:text-slate-400 truncate max-w-[160px]">
                          {item.hostname}
                        </div>}
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-600 dark:text-slate-300 whitespace-nowrap">
                      {item.cves[0] || "\u2014"}
                      {item.cves.length > 1 && <span className="text-slate-400 ml-1">+{item.cves.length - 1}</span>}
                    </td>
                    <td className="py-3 px-3 whitespace-nowrap">
                      <StatusLabel status={item.status} />
                    </td>
                    <td className="py-3 px-5 text-right text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                      {formatRelativeTime(item.lastSeen)}
                    </td>
                  </tr>)}
            </tbody>
          </table>
        </div>
      </div>
    </div>;
}
export {
  VulnerabilitiesView
};
