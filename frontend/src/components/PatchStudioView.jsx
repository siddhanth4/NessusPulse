import { useEffect, useMemo, useState } from "react";
import {
  Check,
  CheckCircle2,
  Circle,
  Copy,
  Download,
  FileCode2,
  Package,
  RefreshCw,
  ShieldAlert,
  ShieldCheck,
  Undo2,
  Wrench
} from "lucide-react";
import {
  SEVERITY_ORDER,
  TARGET_OS_OPTIONS
} from "../types/nessus";
import { SeverityIndicator, StatusLabel } from "./SeverityIndicator";
function downloadText(filename, content, mime = "text/plain;charset=utf-8") {
  const blob = new Blob([content], { type: mime });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  a.click();
  URL.revokeObjectURL(url);
}
function inferDefaultOs(finding) {
  if (!finding) return "Ubuntu / Debian Linux";
  const hay = `${finding.pluginName} ${finding.family} ${finding.hostname || ""}`.toLowerCase();
  if (/windows|smb|rdp|bluekeep|ms17|iis|powershell|dc01/.test(hay)) return "Windows Server / 10 / 11";
  if (/kali/.test(hay)) return "Kali Linux / Lab VM";
  if (/rhel|centos|rocky|fedora|alma/.test(hay)) return "RHEL / CentOS / Rocky";
  if (/docker|container|kubernetes|k8s/.test(hay)) return "Docker / Container";
  return "Ubuntu / Debian Linux";
}
function PatchStudioView({
  findings,
  scans,
  selectedFindingId,
  onSelectFindingId,
  onPlaybookGenerated,
  onUpdateStatus,
  onToggleStep,
  onNotify
}) {
  const [scanFilter, setScanFilter] = useState("All");
  const [targetOs, setTargetOs] = useState("Ubuntu / Debian Linux");
  const [engineMode, setEngineMode] = useState("offline");
  const [isGenerating, setIsGenerating] = useState(false);
  const [isBundling, setIsBundling] = useState(false);
  const [error, setError] = useState(null);
  const [copiedKey, setCopiedKey] = useState(null);
  const [bundleSelection, setBundleSelection] = useState([]);
  const [activeTab, setActiveTab] = useState("steps");
  const priorityFindings = useMemo(() => {
    return findings.filter((f) => f.severity === "Critical" || f.severity === "High").filter((f) => scanFilter === "All" || f.scanId === scanFilter).sort((a, b) => {
      const diff = SEVERITY_ORDER[b.severity] - SEVERITY_ORDER[a.severity];
      if (diff !== 0) return diff;
      if (a.status === "Resolved" && b.status !== "Resolved") return 1;
      if (b.status === "Resolved" && a.status !== "Resolved") return -1;
      return b.cvssScore - a.cvssScore;
    });
  }, [findings, scanFilter]);
  const activeFinding = useMemo(() => {
    if (selectedFindingId) {
      const hit = priorityFindings.find((f) => f.id === selectedFindingId);
      if (hit) return hit;
    }
    return priorityFindings[0] || null;
  }, [priorityFindings, selectedFindingId]);
  useEffect(() => {
    if (activeFinding) {
      setTargetOs(activeFinding.playbook?.targetOs || inferDefaultOs(activeFinding));
      setError(null);
    }
  }, [activeFinding?.id]);
  function copyText(key, text) {
    void navigator.clipboard.writeText(text);
    setCopiedKey(key);
    window.setTimeout(() => setCopiedKey(null), 1600);
  }
  function toggleBundleCheck(id) {
    setBundleSelection(
      (prev) => prev.includes(id) ? prev.filter((item) => item !== id) : prev.length >= 6 ? prev : [...prev, id]
    );
  }
  async function handleGeneratePlaybook(finding) {
    setIsGenerating(true);
    setError(null);
    try {
      const res = await fetch(`/api/findings/${encodeURIComponent(finding.id)}/playbook`, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "NessusPulse"
        },
        body: JSON.stringify({ targetOs, mode: engineMode })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Failed to generate remediation playbook.");
      }
      if (data.finding) {
        onPlaybookGenerated(data.finding);
        onNotify(`Patch playbook ready for ${finding.pluginName.slice(0, 40)}.`);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Unable to generate playbook.");
    } finally {
      setIsGenerating(false);
    }
  }
  async function handleDownloadBundle() {
    if (bundleSelection.length === 0) return;
    setIsBundling(true);
    setError(null);
    try {
      const res = await fetch("/api/remediate/bundle", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          "X-Requested-With": "NessusPulse"
        },
        body: JSON.stringify({ findingIds: bundleSelection, targetOs, mode: engineMode })
      });
      const data = await res.json();
      if (!res.ok) {
        throw new Error(data.error || "Failed to build patch bundle.");
      }
      downloadText(data.filename, data.script);
      onNotify(`Downloaded master patch bundle (${data.includedCount} findings).`);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Bundle generation failed.");
    } finally {
      setIsBundling(false);
    }
  }
  function handleStepCheck(playbook, stepId) {
    if (!activeFinding) return;
    const current = playbook.completedStepIds || [];
    const next = current.includes(stepId) ? current.filter((id) => id !== stepId) : [...current, stepId];
    onToggleStep(activeFinding.id, next);
  }
  if (priorityFindings.length === 0) {
    return <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-12 text-center">
        <ShieldCheck className="w-8 h-8 mx-auto text-emerald-500 mb-3" />
        <h2 className="font-display text-xl font-semibold text-slate-900 dark:text-slate-100">
          No Critical or High findings in this scope
        </h2>
        <p className="mt-2 text-sm text-slate-600 dark:text-slate-400">
          Import a Nessus scan log or select another scan filter to generate targeted security patch playbooks.
        </p>
      </div>;
  }
  const pb = activeFinding?.playbook;
  const completedCount = pb?.completedStepIds?.length ?? 0;
  const totalSteps = pb?.steps?.length ?? 0;
  const progressPct = totalSteps > 0 ? Math.round(completedCount / totalSteps * 100) : 0;
  return <div className="space-y-5">
      {
    /* Studio Header Bar */
  }
      <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] px-5 py-4 flex flex-col lg:flex-row lg:items-center lg:justify-between gap-4">
        <div>
          <h2 className="font-display text-lg font-semibold text-slate-900 dark:text-slate-100">
            Instant Patch & Remediation Studio
          </h2>
          <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
            Turns every Critical &amp; High Nessus finding into OS-specific patch steps, instant workarounds, verification checks, and downloadable scripts.
          </p>
        </div>

        <div className="flex flex-wrap items-center gap-2.5">
          <select
    value={scanFilter}
    onChange={(e) => setScanFilter(e.target.value)}
    aria-label="Filter Critical and High findings by scan"
    className="px-3 py-2 text-xs rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-red-500/40"
  >
            <option value="All">All scans ({scans.length})</option>
            {scans.map((s) => <option key={s.id} value={s.id}>
                {s.name}
              </option>)}
          </select>

          <button
    type="button"
    onClick={handleDownloadBundle}
    disabled={bundleSelection.length === 0 || isBundling}
    className="inline-flex items-center gap-2 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap disabled:opacity-45"
  >
            <Package className="w-3.5 h-3.5" />
            {isBundling ? "Bundling Patches..." : `Bundle Selected (${bundleSelection.length}/6)`}
          </button>
        </div>
      </div>

      {
    /* Main Split: Left Priority Queue + Right Playbook Workspace */
  }
      <div className="grid grid-cols-1 xl:grid-cols-12 gap-6 items-start">
        {
    /* Queue */
  }
        <div className="xl:col-span-4 border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
          <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between text-xs">
            <span className="font-semibold text-slate-900 dark:text-slate-100">
              Critical &amp; High Queue ({priorityFindings.length})
            </span>
            <span className="text-slate-500 dark:text-slate-400">Tick to bundle</span>
          </div>
          <div className="divide-y divide-slate-100 dark:divide-slate-800/80 max-h-[680px] overflow-y-auto">
            {priorityFindings.map((item) => {
    const isSelected = activeFinding?.id === item.id;
    const isChecked = bundleSelection.includes(item.id);
    return <div
      key={item.id}
      onClick={() => onSelectFindingId(item.id)}
      className={`flex items-start gap-3 px-4 py-3.5 cursor-pointer transition-colors ${isSelected ? "bg-slate-100 dark:bg-slate-800/70" : "hover:bg-slate-50 dark:hover:bg-slate-800/35"}`}
    >
                  <input
      type="checkbox"
      checked={isChecked}
      onChange={(e) => {
        e.stopPropagation();
        toggleBundleCheck(item.id);
      }}
      onClick={(e) => e.stopPropagation()}
      aria-label={`Select ${item.pluginName} for batch patch bundle`}
      className="mt-1 h-4 w-4 rounded border-slate-300 dark:border-slate-600 accent-red-600 shrink-0"
    />
                  <div className="min-w-0 flex-1">
                    <div className="flex items-center justify-between gap-2">
                      <SeverityIndicator severity={item.severity} />
                      <span className="font-mono text-[11px] text-slate-500 dark:text-slate-400 tabular-nums">
                        CVSS {item.cvssScore.toFixed(1)}
                      </span>
                    </div>
                    <div className="mt-1 text-sm font-medium text-slate-900 dark:text-slate-100 leading-snug line-clamp-2">
                      {item.pluginName}
                    </div>
                    <div className="mt-1 flex items-center justify-between gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <span className="font-mono truncate tabular-nums">
                        {item.host}{item.port > 0 ? `:${item.port}` : ""}
                      </span>
                      <span className="shrink-0">
                        {item.playbook ? <span className="text-emerald-600 dark:text-emerald-400 font-medium">
                            Playbook ready
                          </span> : <StatusLabel status={item.status} />}
                      </span>
                    </div>
                  </div>
                </div>;
  })}
          </div>
        </div>

        {
    /* Playbook Detail Panel */
  }
        <div className="xl:col-span-8 space-y-5">
          {activeFinding && <>
              {
    /* Active Finding Control Header */
  }
              <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-6 space-y-4">
                <div className="flex flex-col md:flex-row md:items-start md:justify-between gap-4">
                  <div className="min-w-0">
                    <div className="flex flex-wrap items-center gap-2 text-xs text-slate-500 dark:text-slate-400">
                      <SeverityIndicator severity={activeFinding.severity} />
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">CVSS {activeFinding.cvssScore.toFixed(1)}</span>
                      <span aria-hidden="true">·</span>
                      <span className="font-mono tabular-nums">
                        {activeFinding.host}{activeFinding.port > 0 ? `:${activeFinding.port}/${activeFinding.protocol}` : ""}
                      </span>
                      {activeFinding.cves[0] && <>
                          <span aria-hidden="true">·</span>
                          <span className="font-mono">{activeFinding.cves.join(", ")}</span>
                        </>}
                    </div>
                    <h3 className="mt-2 font-display text-xl font-semibold text-slate-900 dark:text-slate-100 leading-snug">
                      {activeFinding.pluginName}
                    </h3>
                    <p className="mt-1 text-xs text-slate-500 dark:text-slate-400">
                      From scan: {activeFinding.scanName}
                    </p>
                  </div>

                  {activeFinding.status !== "Resolved" ? <button
    type="button"
    onClick={() => onUpdateStatus(activeFinding.id, "Resolved")}
    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-emerald-300 dark:border-emerald-800 text-emerald-700 dark:text-emerald-400 hover:bg-emerald-50 dark:hover:bg-emerald-950/30 transition-colors whitespace-nowrap shrink-0"
  >
                      <CheckCircle2 className="w-3.5 h-3.5" />
                      Mark Patched
                    </button> : <button
    type="button"
    onClick={() => onUpdateStatus(activeFinding.id, "Open")}
    className="inline-flex items-center gap-1.5 px-3.5 py-2 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors whitespace-nowrap shrink-0"
  >
                      Reopen
                    </button>}
                </div>

                {
    /* OS Selector + Engine Toggle + Generate Action */
  }
                <div className="pt-4 border-t border-slate-200 dark:border-slate-800 space-y-3">
                  <div className="flex flex-col sm:flex-row sm:items-end gap-3">
                    <div className="flex-1">
                      <label htmlFor="target-os-select" className="block text-xs text-slate-500 dark:text-slate-400 mb-1">
                        Target Host Operating System
                      </label>
                      <select
    id="target-os-select"
    value={targetOs}
    onChange={(e) => setTargetOs(e.target.value)}
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-900 dark:text-slate-100 focus:outline-none focus:ring-2 focus:ring-red-500/40"
  >
                        {TARGET_OS_OPTIONS.map((os) => <option key={os} value={os}>
                            {os}
                          </option>)}
                      </select>
                    </div>

                    <div>
                      <div className="text-xs text-slate-500 mb-1">Remediation Mode</div>
                      <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 border border-slate-200">
                        <button
    type="button"
    onClick={() => setEngineMode("offline")}
    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${engineMode === "offline" ? "bg-white text-slate-900 shadow-sm" : "text-slate-600 hover:text-slate-900"}`}
  >
                          Built-In (Instant)
                        </button>
                        <button
    type="button"
    onClick={() => setEngineMode("ai")}
    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${engineMode === "ai" ? "bg-white text-slate-900 shadow-sm" : "text-slate-600 hover:text-slate-900"}`}
  >
                          AI Remediation
                        </button>
                      </div>
                    </div>

                    <button
    type="button"
    onClick={() => handleGeneratePlaybook(activeFinding)}
    disabled={isGenerating}
    className="w-full sm:w-auto inline-flex items-center justify-center gap-2 px-5 py-2.5 text-sm font-medium rounded-lg bg-red-600 text-white hover:bg-red-700 transition-colors whitespace-nowrap disabled:opacity-60"
  >
                      {pb ? <RefreshCw className={`w-4 h-4 ${isGenerating ? "animate-spin" : ""}`} /> : <Wrench className="w-4 h-4" />}
                      {isGenerating ? engineMode === "ai" ? "Generating AI Plan..." : "Building..." : pb ? "Regenerate Playbook" : engineMode === "ai" ? "Generate AI Playbook" : "Generate Patch Playbook"}
                    </button>
                  </div>
                  <div className="text-xs text-slate-500">
                    {engineMode === "offline" ? "Built-In mode runs 100% locally with zero API key needed and generates patch scripts instantly." : "AI Remediation generates a tailored defensive patch playbook for this exact finding and OS using the server-side Gemini API."}
                  </div>
                </div>

                {error && <div className="px-4 py-3 rounded-lg border border-red-300 dark:border-red-800 bg-red-50 dark:bg-red-950/30 text-xs text-red-700 dark:text-red-300">
                    {error}
                  </div>}
              </div>

              {
    /* Generated Playbook Workspace */
  }
              {!pb ? <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-8 space-y-4">
                  <div className="flex items-start gap-3">
                    <ShieldAlert className="w-5 h-5 text-red-500 mt-0.5 shrink-0" />
                    <div>
                      <h4 className="font-display text-base font-semibold text-slate-900 dark:text-slate-100">
                        Ready to build your step-by-step fix &amp; security patch
                      </h4>
                      <p className="mt-1 text-sm text-slate-600 dark:text-slate-400 leading-relaxed">
                        Unlike Nessus Essentials (which stops at reporting the issue), clicking <span className="font-medium text-slate-900 dark:text-slate-100">Generate Patch Playbook</span> builds a tailored remediation plan for <span className="font-medium">{targetOs}</span>: an instant zero-downtime workaround, ordered patching commands, a downloadable defensive <span className="font-mono text-xs">{targetOs.includes("Windows") ? ".ps1" : ".sh"}</span> script, verification commands, and rollback steps.
                      </p>
                    </div>
                  </div>
                  <div className="border-t border-slate-200 dark:border-slate-800 pt-4 text-xs text-slate-600 dark:text-slate-400">
                    <span className="font-semibold text-slate-900 dark:text-slate-200">Nessus Baseline Hint: </span>
                    {activeFinding.solution}
                  </div>
                </div> : <div className="space-y-5">
                  {
    /* Safety + Impact Summary */
  }
                  <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] p-5 space-y-4">
                    <div className="grid grid-cols-1 md:grid-cols-3 gap-4 text-xs border-b border-slate-200 dark:border-slate-800 pb-4">
                      <div>
                        <div className="text-slate-500">Patch Method</div>
                        <div className="mt-0.5 font-medium text-slate-900">
                          {pb.patchMethod}
                        </div>
                        <div className="mt-0.5 text-[11px] text-slate-500">
                          {pb.engine === "ai" ? "Source: AI Remediation" : "Source: Built-In Engine"}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500 dark:text-slate-400">Estimated Downtime</div>
                        <div className="mt-0.5 font-medium text-slate-900 dark:text-slate-100">
                          {pb.estimatedDowntime}
                        </div>
                      </div>
                      <div>
                        <div className="text-slate-500 dark:text-slate-400">Progress</div>
                        <div className="mt-0.5 font-mono font-semibold tabular-nums text-slate-900 dark:text-slate-100">
                          {completedCount}/{totalSteps} steps ({progressPct}%)
                        </div>
                      </div>
                    </div>

                    <div className="grid grid-cols-1 md:grid-cols-2 gap-4 text-sm">
                      <div>
                        <h4 className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">Root Cause</h4>
                        <p className="text-slate-700 dark:text-slate-300 leading-relaxed">{pb.rootCause}</p>
                      </div>
                      <div>
                        <h4 className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1">Impact If Unpatched</h4>
                        <p className="text-slate-700 dark:text-slate-300 leading-relaxed">{pb.attackImpact}</p>
                      </div>
                    </div>

                    {
    /* Zero-Downtime Workaround */
  }
                    <div className="border-t border-slate-200 dark:border-slate-800 pt-4">
                      <div className="flex items-center justify-between gap-2 mb-1.5">
                        <h4 className="text-xs font-semibold text-amber-700 dark:text-amber-400">
                          Instant Workaround (Before Patch Window) — {pb.immediateWorkaround.title}
                        </h4>
                        <button
    type="button"
    onClick={() => copyText("workaround", pb.immediateWorkaround.command)}
    className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
  >
                          {copiedKey === "workaround" ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                          {copiedKey === "workaround" ? "Copied" : "Copy"}
                        </button>
                      </div>
                      <p className="text-xs text-slate-600 dark:text-slate-400 mb-2">
                        {pb.immediateWorkaround.description}
                      </p>
                      <pre className="p-3 rounded-lg bg-slate-950 text-slate-200 font-mono text-xs overflow-x-auto">
                        <code>{pb.immediateWorkaround.command}</code>
                      </pre>
                    </div>
                  </div>

                  {
    /* Interactive Playbook Tabs */
  }
                  <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-white dark:bg-[#111827] overflow-hidden">
                    <div className="flex flex-wrap items-center justify-between gap-3 px-5 py-3 border-b border-slate-200 dark:border-slate-800">
                      <div className="flex items-center gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 overflow-x-auto">
                        {[
    { id: "steps", label: `Patch Steps (${totalSteps})` },
    { id: "script", label: `Auto Script (${pb.scriptLanguage})` },
    { id: "verify", label: `Verify Fix (${pb.verificationCommands.length})` },
    { id: "rollback", label: `Rollback (${pb.rollbackSteps.length})` }
  ].map((tab) => <button
    key={tab.id}
    type="button"
    onClick={() => setActiveTab(tab.id)}
    className={`px-3 py-1.5 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${activeTab === tab.id ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm" : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"}`}
  >
                            {tab.label}
                          </button>)}
                      </div>

                      {activeTab === "script" && <div className="flex items-center gap-2">
                          <button
    type="button"
    onClick={() => downloadText(pb.scriptFilename, pb.patchScript)}
    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg border border-slate-300 dark:border-slate-700 text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800"
  >
                            <Download className="w-3.5 h-3.5" />
                            {pb.scriptFilename}
                          </button>
                          <button
    type="button"
    onClick={() => copyText("full-script", pb.patchScript)}
    className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-lg bg-slate-900 dark:bg-slate-100 text-white dark:text-slate-900"
  >
                            {copiedKey === "full-script" ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                            {copiedKey === "full-script" ? "Copied" : "Copy Script"}
                          </button>
                        </div>}
                    </div>

                    <div className="p-5">
                      {activeTab === "steps" && <div className="space-y-4">
                          {pb.steps.map((step, i) => {
    const done = pb.completedStepIds?.includes(step.id);
    return <div
      key={step.id}
      className="border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-2.5"
    >
                                <div className="flex items-start justify-between gap-3">
                                  <button
      type="button"
      onClick={() => handleStepCheck(pb, step.id)}
      className="flex items-start gap-2.5 text-left"
    >
                                    {done ? <CheckCircle2 className="w-4 h-4 text-emerald-500 mt-0.5 shrink-0" /> : <Circle className="w-4 h-4 text-slate-400 mt-0.5 shrink-0" />}
                                    <div>
                                      <div className={`text-sm font-semibold ${done ? "line-through text-slate-500" : "text-slate-900 dark:text-slate-100"}`}>
                                        {i + 1}. {step.title}
                                      </div>
                                      <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                                        {step.explanation}
                                        {step.requiresSudoOrAdmin ? " \xB7 Requires root / Administrator." : ""}
                                      </p>
                                    </div>
                                  </button>
                                  <button
      type="button"
      onClick={() => copyText(step.id, step.command)}
      className="p-1.5 rounded-md text-slate-500 hover:text-slate-900 dark:hover:text-white hover:bg-slate-100 dark:hover:bg-slate-800 shrink-0"
      aria-label={`Copy command for step ${i + 1}`}
    >
                                    {copiedKey === step.id ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                                  </button>
                                </div>
                                <pre className="p-3 rounded-lg bg-slate-950 text-slate-200 font-mono text-xs overflow-x-auto">
                                  <code>{step.command}</code>
                                </pre>
                              </div>;
  })}
                        </div>}

                      {activeTab === "script" && <div className="space-y-3">
                          <div className="flex items-start gap-2 text-xs text-amber-700 dark:text-amber-400">
                            <FileCode2 className="w-4 h-4 shrink-0 mt-0.5" />
                            <span>
                              Take a VMware snapshot and review this script before running it on your target host ({activeFinding.host}). It is generated for safe manual execution inside your VM — nothing runs automatically on the server.
                            </span>
                          </div>
                          <pre className="p-4 rounded-lg bg-slate-950 text-slate-200 font-mono text-xs leading-relaxed overflow-x-auto max-h-[420px]">
                            <code>{pb.patchScript}</code>
                          </pre>
                        </div>}

                      {activeTab === "verify" && <div className="space-y-4">
                          {pb.verificationCommands.map((v, idx) => <div key={idx} className="border border-slate-200 dark:border-slate-800 rounded-lg p-4 space-y-2">
                              <div className="flex items-center justify-between gap-2">
                                <span className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                                  {v.label}
                                </span>
                                <button
    type="button"
    onClick={() => copyText(`verify-${idx}`, v.command)}
    className="inline-flex items-center gap-1 text-xs font-medium text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-white"
  >
                                  {copiedKey === `verify-${idx}` ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                                  Copy
                                </button>
                              </div>
                              <pre className="p-3 rounded-lg bg-slate-950 text-slate-200 font-mono text-xs overflow-x-auto">
                                <code>{v.command}</code>
                              </pre>
                              <div className="text-xs text-emerald-700 dark:text-emerald-400">
                                Expected result: {v.expectedResult}
                              </div>
                            </div>)}
                        </div>}

                      {activeTab === "rollback" && <div className="space-y-2.5">
                          <div className="flex items-center gap-2 text-xs text-slate-500 dark:text-slate-400 mb-3">
                            <Undo2 className="w-3.5 h-3.5" />
                            Follow these steps if a service fails to start after applying the patch.
                          </div>
                          <ol className="space-y-2.5 list-decimal list-inside text-sm text-slate-700 dark:text-slate-300">
                            {pb.rollbackSteps.map((step, i) => <li key={i} className="leading-relaxed">
                                {step}
                              </li>)}
                          </ol>
                        </div>}
                    </div>
                  </div>
                </div>}
            </>}
        </div>
      </div>
    </div>;
}
export {
  PatchStudioView
};
