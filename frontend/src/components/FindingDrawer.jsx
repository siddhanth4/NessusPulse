import { ExternalLink, Wrench, X } from "lucide-react";
import { buildSafeNvdUrl, SeverityIndicator } from "./SeverityIndicator";
const STATUS_OPTIONS = ["Open", "In Progress", "Resolved", "Accepted"];
function FindingDrawer({
  finding,
  onClose,
  onUpdateStatus,
  onOpenPatchStudio
}) {
  if (!finding) return null;
  const isPatchPriority = finding.severity === "Critical" || finding.severity === "High";
  return <div className="fixed inset-0 z-50 flex justify-end no-print">
      <div
    className="fixed inset-0 bg-slate-950/50 backdrop-blur-[1px]"
    onClick={onClose}
    aria-hidden="true"
  />
      <aside
    role="dialog"
    aria-modal="true"
    aria-label={finding.pluginName}
    className="relative z-10 w-full max-w-xl bg-white dark:bg-[#0F172A] border-l border-slate-200 dark:border-slate-800 h-full flex flex-col shadow-2xl"
  >
        <div className="flex items-start justify-between gap-4 px-6 py-5 border-b border-slate-200 dark:border-slate-800">
          <div className="min-w-0">
            <div className="flex items-center gap-3 text-xs text-slate-500 dark:text-slate-400">
              <SeverityIndicator severity={finding.severity} />
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">CVSS {finding.cvssScore.toFixed(1)}</span>
              <span aria-hidden="true">·</span>
              <span className="font-mono tabular-nums">Plugin {finding.pluginId}</span>
            </div>
            <h2 className="mt-2 font-display text-lg font-semibold leading-snug text-slate-900 dark:text-slate-100">
              {finding.pluginName}
            </h2>
          </div>
          <button
    type="button"
    onClick={onClose}
    aria-label="Close finding details"
    className="p-2 rounded-lg text-slate-500 hover:text-slate-900 dark:text-slate-400 dark:hover:text-slate-100 hover:bg-slate-100 dark:hover:bg-slate-800 transition-colors shrink-0"
  >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="flex-1 overflow-y-auto px-6 py-5 space-y-6">
          {
    /* Primary Patch Studio CTA for Critical / High */
  }
          {isPatchPriority && <div className="border border-slate-200 dark:border-slate-800 rounded-xl bg-slate-50 dark:bg-slate-900/70 p-4 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
              <div>
                <div className="text-sm font-semibold text-slate-900 dark:text-slate-100">
                  {finding.playbook ? "Patch Playbook Ready" : "Need exact patch commands?"}
                </div>
                <p className="text-xs text-slate-600 dark:text-slate-400 mt-0.5">
                  {finding.playbook ? `${finding.playbook.targetOs} \xB7 ${finding.playbook.completedStepIds.length}/${finding.playbook.steps.length} steps completed` : "Generate OS-specific mitigation steps, workaround, verification check & downloadable script."}
                </p>
              </div>
              <button
    type="button"
    onClick={() => {
      onClose();
      onOpenPatchStudio(finding.id);
    }}
    className="inline-flex items-center justify-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-red-600 text-white hover:bg-red-700 transition-colors whitespace-nowrap shrink-0"
  >
                <Wrench className="w-3.5 h-3.5" />
                {finding.playbook ? "Open Playbook" : "Generate Patch"}
              </button>
            </div>}

          {
    /* Remediation Status Control */
  }
          <div>
            <div className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
              Remediation Status
            </div>
            <div className="grid grid-cols-4 gap-1 p-1 rounded-lg bg-slate-100 dark:bg-slate-900 border border-slate-200 dark:border-slate-800">
              {STATUS_OPTIONS.map((status) => {
    const active = finding.status === status;
    return <button
      key={status}
      type="button"
      onClick={() => onUpdateStatus(finding.id, status)}
      className={`py-1.5 px-2 text-xs font-medium rounded-md transition-colors whitespace-nowrap ${active ? "bg-white dark:bg-slate-800 text-slate-900 dark:text-slate-100 shadow-sm" : "text-slate-600 dark:text-slate-400 hover:text-slate-900 dark:hover:text-slate-200"}`}
    >
                    {status}
                  </button>;
  })}
            </div>
          </div>

          <dl className="grid grid-cols-2 gap-y-4 gap-x-6 text-sm border-y border-slate-200 dark:border-slate-800 py-4">
            <div className="col-span-2">
              <dt className="text-xs text-slate-500 dark:text-slate-400">Source Scan / File</dt>
              <dd className="mt-0.5 text-xs font-semibold text-[#00755F] truncate">
                {finding.scanName}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500 dark:text-slate-400">Host IP</dt>
              <dd className="mt-0.5 font-mono text-xs text-slate-900 dark:text-slate-100 tabular-nums">
                {finding.host}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500 dark:text-slate-400">Hostname</dt>
              <dd className="mt-0.5 font-mono text-xs text-slate-900 dark:text-slate-100 truncate">
                {finding.hostname || "Unresolved"}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500 dark:text-slate-400">Port / Service</dt>
              <dd className="mt-0.5 font-mono text-xs text-slate-900 dark:text-slate-100 tabular-nums">
                {finding.port > 0 ? `${finding.port}/${finding.protocol} (${finding.service})` : "Host-level check"}
              </dd>
            </div>
            <div>
              <dt className="text-xs text-slate-500 dark:text-slate-400">Plugin Family</dt>
              <dd className="mt-0.5 text-xs text-slate-900 dark:text-slate-100 truncate">
                {finding.family}
              </dd>
            </div>
            {finding.cvssVector && <div className="col-span-2">
                <dt className="text-xs text-slate-500 dark:text-slate-400">CVSS Vector</dt>
                <dd className="mt-0.5 font-mono text-xs text-slate-700 dark:text-slate-300 break-all">
                  {finding.cvssVector}
                </dd>
              </div>}
          </dl>

          {finding.cves.length > 0 && <div>
              <h3 className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-2">
                CVE References
              </h3>
              <div className="flex flex-wrap gap-x-4 gap-y-2">
                {finding.cves.map((cve) => {
    const nvdUrl = buildSafeNvdUrl(cve);
    if (!nvdUrl) return null;
    return <a
      key={cve}
      href={nvdUrl}
      target="_blank"
      rel="noopener noreferrer"
      className="inline-flex items-center gap-1 font-mono text-xs text-blue-600 dark:text-blue-400 hover:underline"
    >
                      {cve}
                      <ExternalLink className="w-3 h-3" />
                    </a>;
  })}
              </div>
            </div>}

          <div>
            <h3 className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
              Synopsis
            </h3>
            <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300">
              {finding.synopsis}
            </p>
          </div>

          <div>
            <h3 className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
              Description
            </h3>
            <p className="text-sm leading-relaxed text-slate-700 dark:text-slate-300 whitespace-pre-wrap">
              {finding.description}
            </p>
          </div>

          <div>
            <h3 className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
              Baseline Nessus Solution Hint
            </h3>
            <p className="text-sm leading-relaxed text-slate-800 dark:text-slate-200 whitespace-pre-wrap">
              {finding.solution}
            </p>
          </div>

          {finding.pluginOutput && <div>
              <h3 className="text-xs font-medium text-slate-500 dark:text-slate-400 mb-1.5">
                Plugin Output
              </h3>
              <pre className="p-3.5 rounded-lg bg-slate-100 dark:bg-slate-950 border border-slate-200 dark:border-slate-800 font-mono text-xs text-slate-800 dark:text-slate-300 whitespace-pre-wrap break-words overflow-x-auto">
                {finding.pluginOutput}
              </pre>
            </div>}
        </div>
      </aside>
    </div>;
}
export {
  FindingDrawer
};
