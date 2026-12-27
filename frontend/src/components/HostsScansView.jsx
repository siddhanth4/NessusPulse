import { useMemo } from "react";
import { Trash2 } from "lucide-react";
import { formatRelativeTime } from "./SeverityIndicator";
function HostsScansView({
  scans,
  findings,
  onNavigate,
  onDeleteScan,
  isBusy
}) {
  const hosts = useMemo(() => {
    const map = /* @__PURE__ */ new Map();
    for (const f of findings) {
      const entry = map.get(f.host) || {
        host: f.host,
        hostname: f.hostname,
        critical: 0,
        high: 0,
        medium: 0,
        low: 0,
        info: 0,
        openPorts: /* @__PURE__ */ new Set(),
        maxCvss: 0,
        exploits: 0,
        total: 0
      };
      if (f.hostname && !entry.hostname) entry.hostname = f.hostname;
      if (f.severity === "Critical") entry.critical += 1;
      else if (f.severity === "High") entry.high += 1;
      else if (f.severity === "Medium") entry.medium += 1;
      else if (f.severity === "Low") entry.low += 1;
      else entry.info += 1;
      if (f.port > 0) entry.openPorts.add(`${f.port}/${f.protocol}`);
      if (f.cvssScore > entry.maxCvss) entry.maxCvss = f.cvssScore;
      if (f.exploitAvailable && f.status !== "Resolved") entry.exploits += 1;
      entry.total += 1;
      map.set(f.host, entry);
    }
    return Array.from(map.values()).sort(
      (a, b) => b.critical * 100 + b.high * 20 + b.total - (a.critical * 100 + a.high * 20 + a.total)
    );
  }, [findings]);
  return <div className="space-y-8">
      {
    /* Hosts Attack Surface Matrix */
  }
      <section className="space-y-3">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
            Target Host Exposure
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Click any VM or subnet host to inspect all associated vulnerabilities
          </p>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">Host IP / Name</th>
                  <th className="py-3 px-3 text-right">Critical</th>
                  <th className="py-3 px-3 text-right">High</th>
                  <th className="py-3 px-3 text-right">Medium</th>
                  <th className="py-3 px-3 text-right">Low</th>
                  <th className="py-3 px-3 text-right">Max CVSS</th>
                  <th className="py-3 px-5">Detected Ports</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {hosts.length === 0 ? <tr>
                    <td colSpan={7} className="py-10 px-5 text-center text-sm text-slate-500 dark:text-slate-400">
                      No hosts recorded yet. Import a scan or connect the Kali bridge.
                    </td>
                  </tr> : hosts.map((h) => {
    const portList = Array.from(h.openPorts).slice(0, 5);
    const morePorts = h.openPorts.size - portList.length;
    return <tr
      key={h.host}
      onClick={() => onNavigate("vulnerabilities", "All", h.host)}
      className="hover:bg-slate-50 dark:hover:bg-slate-800/40 cursor-pointer transition-colors"
    >
                        <td className="py-3.5 px-5">
                          <div className="font-mono text-sm font-medium text-slate-900 dark:text-slate-100 tabular-nums">
                            {h.host}
                          </div>
                          <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                            {h.hostname || "Unresolved hostname"}
                            {h.exploits > 0 ? ` \xB7 ${h.exploits} exploitable` : ""}
                          </div>
                        </td>
                        <td className="py-3.5 px-3 text-right font-mono text-sm font-semibold tabular-nums text-red-600 dark:text-red-400">
                          {h.critical}
                        </td>
                        <td className="py-3.5 px-3 text-right font-mono text-sm font-medium tabular-nums text-orange-600 dark:text-orange-400">
                          {h.high}
                        </td>
                        <td className="py-3.5 px-3 text-right font-mono text-sm tabular-nums text-amber-600 dark:text-amber-400">
                          {h.medium}
                        </td>
                        <td className="py-3.5 px-3 text-right font-mono text-sm tabular-nums text-blue-600 dark:text-blue-400">
                          {h.low}
                        </td>
                        <td className="py-3.5 px-3 text-right font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                          {h.maxCvss.toFixed(1)}
                        </td>
                        <td className="py-3.5 px-5 font-mono text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                          {portList.length > 0 ? portList.join(", ") : "Host-level"}
                          {morePorts > 0 ? ` +${morePorts}` : ""}
                        </td>
                      </tr>;
  })}
              </tbody>
            </table>
          </div>
        </div>
      </section>

      {
    /* Ingested Scan Runs */
  }
      <section className="space-y-3">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
            Ingested Scans
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400">
            Manage synced batches from Kali Linux Nessus Essentials, DevTools JSON, or pasted imports
          </p>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
          <div className="overflow-x-auto">
            <table className="w-full text-left border-collapse">
              <thead>
                <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                  <th className="py-3 px-5">Scan Name</th>
                  <th className="py-3 px-3">Target Scope</th>
                  <th className="py-3 px-3">Source</th>
                  <th className="py-3 px-3 text-right">Findings</th>
                  <th className="py-3 px-3 text-right">Completed</th>
                  <th className="py-3 px-5 text-right">Action</th>
                </tr>
              </thead>
              <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80 text-sm">
                {scans.length === 0 ? <tr>
                    <td colSpan={6} className="py-10 px-5 text-center text-sm text-slate-500 dark:text-slate-400">
                      No scans stored.
                    </td>
                  </tr> : scans.map((scan) => <tr key={scan.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40 transition-colors">
                      <td className="py-3.5 px-5">
                        <div className="font-medium text-slate-900 dark:text-slate-100">
                          {scan.name}
                        </div>
                        <div className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
                          {scan.policy} · {scan.scanner}
                        </div>
                      </td>
                      <td className="py-3.5 px-3 font-mono text-xs text-slate-700 dark:text-slate-300 tabular-nums">
                        {scan.target}
                      </td>
                      <td className="py-3.5 px-3 text-xs text-slate-600 dark:text-slate-400 whitespace-nowrap">
                        {scan.source}
                      </td>
                      <td className="py-3.5 px-3 text-right font-mono text-sm font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                        {scan.findingCount}
                      </td>
                      <td className="py-3.5 px-3 text-right text-xs text-slate-500 dark:text-slate-400 tabular-nums whitespace-nowrap">
                        {formatRelativeTime(scan.completedAt)}
                      </td>
                      <td className="py-3.5 px-5 text-right">
                        <button
    type="button"
    onClick={() => onDeleteScan(scan.id)}
    disabled={isBusy}
    aria-label={`Delete scan ${scan.name}`}
    className="inline-flex items-center gap-1 px-2.5 py-1.5 text-xs font-medium rounded-lg text-slate-500 hover:text-red-600 dark:text-slate-400 dark:hover:text-red-400 hover:bg-red-50 dark:hover:bg-red-950/30 transition-colors disabled:opacity-50"
  >
                          <Trash2 className="w-3.5 h-3.5" />
                          Delete
                        </button>
                      </td>
                    </tr>)}
              </tbody>
            </table>
          </div>
        </div>
      </section>
    </div>;
}
export {
  HostsScansView
};
