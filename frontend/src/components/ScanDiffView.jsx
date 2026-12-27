import { useMemo, useState } from "react";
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
import { ArrowRight, Wrench } from "lucide-react";
import { SEVERITY_ORDER } from "../types/nessus";
import { SeverityIndicator } from "./SeverityIndicator";
function matchKey(f) {
  return `${f.pluginId}::${f.port}::${f.protocol}`;
}
function ScanDiffView({
  scans,
  findings,
  isDark,
  onOpenInPatchStudio
}) {
  const [baselineId, setBaselineId] = useState(scans[scans.length - 1]?.id || "");
  const [afterId, setAfterId] = useState(scans[0]?.id || "");
  const [tab, setTab] = useState("remaining");
  const diff = useMemo(() => {
    const baseList = findings.filter((f) => f.scanId === baselineId);
    const afterList = findings.filter((f) => f.scanId === afterId);
    const baseMap = /* @__PURE__ */ new Map();
    baseList.forEach((f) => baseMap.set(matchKey(f), f));
    const afterMap = /* @__PURE__ */ new Map();
    afterList.forEach((f) => afterMap.set(matchKey(f), f));
    const fixed = [];
    const remaining = [];
    const introduced = [];
    for (const [k, f] of baseMap) {
      if (afterMap.has(k)) remaining.push(afterMap.get(k));
      else fixed.push(f);
    }
    for (const [k, f] of afterMap) {
      if (!baseMap.has(k)) introduced.push(f);
    }
    const bySeverity = (a, b) => SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity] || b.cvssScore - a.cvssScore;
    fixed.sort(bySeverity);
    remaining.sort(bySeverity);
    introduced.sort(bySeverity);
    const baseCvss = baseList.reduce((sum, f) => sum + f.cvssScore, 0);
    const afterCvss = afterList.reduce((sum, f) => sum + f.cvssScore, 0);
    const fixRate = baseMap.size > 0 ? Math.round(fixed.length / baseMap.size * 100) : 0;
    return {
      fixed,
      remaining,
      introduced,
      baseCount: baseMap.size,
      afterCount: afterMap.size,
      baseCvss: Number(baseCvss.toFixed(1)),
      afterCvss: Number(afterCvss.toFixed(1)),
      fixRate
    };
  }, [findings, baselineId, afterId]);
  if (scans.length < 2) {
    return <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-12 text-center">
        <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-slate-100">
          Import at least 2 scans to verify patches
        </h2>
        <p className="mt-2 max-w-lg mx-auto text-sm text-slate-600 dark:text-slate-400">
          Run a baseline Nessus scan, apply your patch playbooks from Patch Studio, then import your re-scan to automatically prove which vulnerabilities were fixed vs. still open.
        </p>
      </div>;
  }
  const chartData = [
    { name: "Baseline Risk Score", score: diff.baseCvss, color: "#DC2626" },
    { name: "Post-Patch Risk Score", score: diff.afterCvss, color: "#16A34A" }
  ];
  const activeRows = tab === "fixed" ? diff.fixed : tab === "remaining" ? diff.remaining : diff.introduced;
  const axisColor = isDark ? "#94A3B8" : "#64748B";
  const gridColor = isDark ? "#1E293B" : "#E2E8F0";
  return <div className="space-y-6">
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-6 space-y-5">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
            Post-Patch Verification Diff
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Compare a pre-patch scan against a follow-up scan to prove which Critical &amp; High flaws were eliminated.
          </p>
        </div>

        <div className="grid grid-cols-1 md:grid-cols-11 gap-3 items-end">
          <div className="md:col-span-5">
            <label htmlFor="baseline-scan" className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
              Baseline Scan (Before Patch)
            </label>
            <select
    id="baseline-scan"
    value={baselineId}
    onChange={(e) => setBaselineId(e.target.value)}
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
  >
              {scans.map((s) => <option key={s.id} value={s.id}>
                  {s.name} ({s.findingCount})
                </option>)}
            </select>
          </div>
          <div className="md:col-span-1 flex justify-center pb-2 text-slate-400">
            <ArrowRight className="w-4 h-4" />
          </div>
          <div className="md:col-span-5">
            <label htmlFor="after-scan" className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
              Verification Scan (After Patch)
            </label>
            <select
    id="after-scan"
    value={afterId}
    onChange={(e) => setAfterId(e.target.value)}
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100"
  >
              {scans.map((s) => <option key={s.id} value={s.id}>
                  {s.name} ({s.findingCount})
                </option>)}
            </select>
          </div>
        </div>
      </div>

      {
    /* Diff KPI Strip + Comparison Chart */
  }
      <div className="grid grid-cols-1 xl:grid-cols-3 gap-6">
        <div className="xl:col-span-2 grid grid-cols-2 md:grid-cols-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] divide-y md:divide-y-0 md:divide-x divide-slate-200 dark:divide-slate-800 overflow-hidden">
          <div className="p-5">
            <div className="text-xs text-slate-500 dark:text-slate-400">Fix Verification Rate</div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-emerald-600 dark:text-emerald-400">
              {diff.fixRate}%
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">of baseline closed</div>
          </div>
          <div className="p-5">
            <div className="text-xs text-slate-500 dark:text-slate-400">Verified Fixed</div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-slate-900 dark:text-slate-100">
              {diff.fixed.length}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">removed in re-scan</div>
          </div>
          <div className="p-5">
            <div className="text-xs text-slate-500 dark:text-slate-400">Still Open</div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-red-600 dark:text-red-400">
              {diff.remaining.length}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">needs patching</div>
          </div>
          <div className="p-5">
            <div className="text-xs text-slate-500 dark:text-slate-400">Newly Introduced</div>
            <div className="mt-2 font-mono text-3xl font-semibold tabular-nums text-amber-600 dark:text-amber-400">
              {diff.introduced.length}
            </div>
            <div className="mt-1 text-xs text-slate-500 dark:text-slate-400">new exposures</div>
          </div>
        </div>

        <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-5">
          <h3 className="font-display text-sm font-semibold text-slate-900 dark:text-slate-100 mb-3">
            Total CVSS Risk Change
          </h3>
          <div className="h-36 w-full">
            <ResponsiveContainer width="100%" height="100%">
              <BarChart data={chartData} layout="vertical" margin={{ top: 0, right: 16, left: 0, bottom: 0 }}>
                <CartesianGrid strokeDasharray="3 3" stroke={gridColor} horizontal={false} />
                <XAxis type="number" tick={{ fill: axisColor, fontSize: 11, fontFamily: "JetBrains Mono" }} axisLine={false} tickLine={false} />
                <YAxis type="category" dataKey="name" width={132} tick={{ fill: axisColor, fontSize: 11 }} axisLine={false} tickLine={false} />
                <Tooltip
    contentStyle={{
      backgroundColor: isDark ? "#0F172A" : "#FFFFFF",
      border: `1px solid ${isDark ? "#334155" : "#CBD5E1"}`,
      borderRadius: "8px",
      fontSize: "12px"
    }}
  />
                <Bar dataKey="score" radius={[0, 4, 4, 0]}>
                  {chartData.map((c) => <Cell key={c.name} fill={c.color} />)}
                </Bar>
              </BarChart>
            </ResponsiveContainer>
          </div>
        </div>
      </div>

      {
    /* Categorized Diff Table */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
        <div className="px-5 py-3.5 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900">
            <button
    type="button"
    onClick={() => setTab("remaining")}
    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${tab === "remaining" ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm" : "text-slate-600 dark:text-slate-400"}`}
  >
              Still Open ({diff.remaining.length})
            </button>
            <button
    type="button"
    onClick={() => setTab("fixed")}
    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${tab === "fixed" ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm" : "text-slate-600 dark:text-slate-400"}`}
  >
              Verified Fixed ({diff.fixed.length})
            </button>
            <button
    type="button"
    onClick={() => setTab("new")}
    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${tab === "new" ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm" : "text-slate-600 dark:text-slate-400"}`}
  >
              Newly Introduced ({diff.introduced.length})
            </button>
          </div>
        </div>

        <div className="overflow-x-auto">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 dark:border-slate-800 text-xs font-medium text-slate-500 dark:text-slate-400">
                <th className="py-2.5 px-5">Severity</th>
                <th className="py-2.5 px-3 text-right">CVSS</th>
                <th className="py-2.5 px-3">Finding</th>
                <th className="py-2.5 px-3">Port</th>
                <th className="py-2.5 px-5 text-right">Action</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {activeRows.length === 0 ? <tr>
                  <td colSpan={5} className="py-10 px-5 text-center text-sm text-slate-500 dark:text-slate-400">
                    No findings in this diff category.
                  </td>
                </tr> : activeRows.map((f) => <tr key={f.id} className="hover:bg-slate-50 dark:hover:bg-slate-800/40">
                    <td className="py-3 px-5 whitespace-nowrap">
                      <SeverityIndicator severity={f.severity} />
                    </td>
                    <td className="py-3 px-3 text-right font-mono text-xs font-semibold tabular-nums">
                      {f.cvssScore.toFixed(1)}
                    </td>
                    <td className="py-3 px-3">
                      <div className="font-medium text-slate-900 dark:text-slate-100">{f.pluginName}</div>
                      <div className="text-xs text-slate-500 dark:text-slate-400 font-mono">
                        Plugin {f.pluginId} · {f.host}
                      </div>
                    </td>
                    <td className="py-3 px-3 font-mono text-xs text-slate-600 dark:text-slate-400 tabular-nums">
                      {f.port > 0 ? `${f.port}/${f.protocol}` : "Host"}
                    </td>
                    <td className="py-3 px-5 text-right whitespace-nowrap">
                      {tab !== "fixed" && (f.severity === "Critical" || f.severity === "High") ? <button
    type="button"
    onClick={() => onOpenInPatchStudio(f.id)}
    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-red-600 text-white hover:bg-red-700 transition-colors"
  >
                          <Wrench className="w-3 h-3" />
                          Fix in Studio
                        </button> : <span className="text-xs text-slate-500 dark:text-slate-400">
                          {tab === "fixed" ? "Verified closed" : "Monitor"}
                        </span>}
                    </td>
                  </tr>)}
            </tbody>
          </table>
        </div>
      </div>
    </div>;
}
export {
  ScanDiffView
};
