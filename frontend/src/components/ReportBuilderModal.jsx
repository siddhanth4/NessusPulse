import { useMemo, useState } from "react";
import { Download, FileCode2, FileText, Printer, X } from "lucide-react";
import {
  buildReportData,
  DEFAULT_REPORT_OPTIONS,
  generateHtmlReport,
  generateMarkdownReport,
  generatePdfReport,
  generatePlainTextReport,
  getRiskImpactExplanation,
  getVerificationGuidance
} from "../utils/reportGenerator";
function downloadBlob(filename, content, mimeType) {
  const blob = new Blob([content], { type: mimeType });
  const url = URL.createObjectURL(blob);
  const a = document.createElement("a");
  a.href = url;
  a.download = filename;
  document.body.appendChild(a);
  a.click();
  document.body.removeChild(a);
  window.setTimeout(() => URL.revokeObjectURL(url), 1e3);
}
const SEV_COLOR = {
  Critical: "#B91C1C",
  High: "#C2410C",
  Medium: "#B45309",
  Low: "#1D4ED8",
  Info: "#475569"
};
function ReportBuilderModal({
  open,
  onClose,
  scans,
  findings,
  onExportCsv,
  onExportJson,
  onNotify
}) {
  const [options, setOptions] = useState(DEFAULT_REPORT_OPTIONS);
  const [isExporting, setIsExporting] = useState(false);
  const preview = useMemo(() => buildReportData(findings, options), [findings, options]);
  const isFull = options.detailLevel === "full";
  if (!open) return null;
  const update = (key, value) => {
    setOptions((prev) => ({ ...prev, [key]: value }));
  };
  function handleDownloadPdf() {
    if (preview.filteredFindings.length === 0) {
      onNotify("No findings match the selected severity filter.");
      return;
    }
    setIsExporting(true);
    try {
      const filename = generatePdfReport(scans, findings, options);
      onNotify(`Downloaded ${isFull ? "full detailed" : "summarised"} PDF report: ${filename}`);
    } catch (err) {
      const msg = err instanceof Error ? err.message : "PDF export failed.";
      onNotify(`Could not generate PDF: ${msg}`);
    } finally {
      setIsExporting(false);
    }
  }
  function handleDownloadHtml() {
    if (preview.filteredFindings.length === 0) {
      onNotify("No findings match the selected severity filter.");
      return;
    }
    const { filename, content } = generateHtmlReport(scans, findings, options);
    downloadBlob(filename, content, "text/html;charset=utf-8");
    onNotify(`Downloaded ${isFull ? "full detailed" : "summarised"} HTML report: ${filename}`);
  }
  function handleDownloadMarkdown() {
    if (preview.filteredFindings.length === 0) {
      onNotify("No findings match the selected severity filter.");
      return;
    }
    const { filename, content } = generateMarkdownReport(scans, findings, options);
    downloadBlob(filename, content, "text/markdown;charset=utf-8");
    onNotify(`Downloaded ${isFull ? "full detailed" : "summarised"} Markdown report: ${filename}`);
  }
  function handleDownloadText() {
    if (preview.filteredFindings.length === 0) {
      onNotify("No findings match the selected severity filter.");
      return;
    }
    const { filename, content } = generatePlainTextReport(scans, findings, options);
    downloadBlob(filename, content, "text/plain;charset=utf-8");
    onNotify(`Downloaded ${isFull ? "full detailed" : "summarised"} text report: ${filename}`);
  }
  const maxBar = Math.max(1, ...Object.values(preview.counts));
  const previewLimit = isFull ? 3 : 4;
  return <div className="fixed inset-0 z-50 no-print flex items-center justify-center p-4">
      <div
    className="fixed inset-0 bg-slate-900/45 backdrop-blur-[1px]"
    onClick={onClose}
    aria-hidden="true"
  />
      <div
    role="dialog"
    aria-modal="true"
    aria-labelledby="report-builder-title"
    className="relative z-10 w-full max-w-6xl max-h-[90vh] flex flex-col rounded-xl border border-slate-200 bg-white text-slate-900 shadow-2xl overflow-hidden"
  >
        {
    /* Header */
  }
        <div className="flex items-center justify-between gap-4 px-6 py-4 border-b border-slate-200 bg-white">
          <div>
            <h2 id="report-builder-title" className="font-display text-lg font-semibold text-slate-900">
              Generate Standard Report
            </h2>
            <p className="text-xs text-slate-500 mt-0.5">
              Choose between a Summarised Report or a Full Detailed Report containing complete technical information for every vulnerability.
            </p>
          </div>
          <button
    type="button"
    onClick={onClose}
    aria-label="Close report generator"
    className="p-2 rounded-lg text-slate-500 hover:text-slate-900 hover:bg-slate-100 transition-colors"
  >
            <X className="w-4 h-4" />
          </button>
        </div>

        {
    /* Body */
  }
        <div className="flex-1 min-h-0 grid grid-cols-1 lg:grid-cols-12 overflow-hidden">
          {
    /* Left Controls */
  }
          <div className="lg:col-span-4 border-b lg:border-b-0 lg:border-r border-slate-200 bg-slate-50 overflow-y-auto p-5 space-y-4">
            {
    /* Report Mode Selector */
  }
            <div>
              <div className="text-xs font-semibold text-slate-700 mb-2">Report Type</div>
              <div className="grid grid-cols-2 gap-1.5 p-1 rounded-lg bg-slate-200/80 border border-slate-200">
                {[
    ["summary", "Summarised"],
    ["full", "Full Detailed"]
  ].map(([mode, label]) => {
    const active = options.detailLevel === mode;
    return <button
      key={mode}
      type="button"
      onClick={() => update("detailLevel", mode)}
      className={`px-3 py-2 text-xs font-semibold rounded-md transition-colors whitespace-nowrap ${active ? "bg-white text-slate-900 shadow-sm" : "text-slate-600 hover:text-slate-900"}`}
    >
                      {label}
                    </button>;
  })}
              </div>
              <p className="mt-1.5 text-[11px] text-slate-500 leading-relaxed">
                {isFull ? "Includes every vulnerability with full metadata, technical description, risk impact, scanner evidence, remediation, playbooks, and verification steps." : "Concise overview with executive summary, severity chart, key Critical & High findings, and compact inventory table."}
              </p>
            </div>

            <div>
              <label htmlFor="rpt-title" className="block text-xs font-medium text-slate-600 mb-1">
                Report Title
              </label>
              <input
    id="rpt-title"
    type="text"
    value={options.title}
    onChange={(e) => update("title", e.target.value)}
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 bg-white text-slate-900 focus:outline-none focus:ring-2 focus:ring-red-500/30"
  />
            </div>

            <div className="grid grid-cols-1 sm:grid-cols-2 lg:grid-cols-1 gap-3">
              <div>
                <label htmlFor="rpt-org" className="block text-xs font-medium text-slate-600 mb-1">
                  Organization / Client
                </label>
                <input
    id="rpt-org"
    type="text"
    value={options.organization}
    onChange={(e) => update("organization", e.target.value)}
    placeholder="e.g. Acme Security Team"
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 bg-white text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-red-500/30"
  />
              </div>
              <div>
                <label htmlFor="rpt-author" className="block text-xs font-medium text-slate-600 mb-1">
                  Prepared By
                </label>
                <input
    id="rpt-author"
    type="text"
    value={options.preparedBy}
    onChange={(e) => update("preparedBy", e.target.value)}
    placeholder="e.g. Security Analyst"
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 bg-white text-slate-900 placeholder:text-slate-400 focus:outline-none focus:ring-2 focus:ring-red-500/30"
  />
              </div>
            </div>

            <div>
              <label htmlFor="rpt-env" className="block text-xs font-medium text-slate-600 mb-1">
                Target Environment
              </label>
              <input
    id="rpt-env"
    type="text"
    value={options.targetEnv}
    onChange={(e) => update("targetEnv", e.target.value)}
    className="w-full px-3 py-2 text-sm rounded-lg border border-slate-300 bg-white text-slate-900 focus:outline-none focus:ring-2 focus:ring-red-500/30"
  />
            </div>

            <div className="grid grid-cols-2 gap-3">
              <div>
                <label htmlFor="rpt-class" className="block text-xs font-medium text-slate-600 mb-1">
                  Classification
                </label>
                <select
    id="rpt-class"
    value={options.classification}
    onChange={(e) => update("classification", e.target.value)}
    className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 bg-white text-slate-900 focus:outline-none focus:ring-2 focus:ring-red-500/30"
  >
                  <option value="Confidential">Confidential</option>
                  <option value="Internal">Internal</option>
                  <option value="Restricted">Restricted</option>
                  <option value="Public">Public</option>
                </select>
              </div>
              <div>
                <label htmlFor="rpt-scope" className="block text-xs font-medium text-slate-600 mb-1">
                  Severity Scope
                </label>
                <select
    id="rpt-scope"
    value={options.severityScope}
    onChange={(e) => update("severityScope", e.target.value)}
    className="w-full px-3 py-2 text-xs rounded-lg border border-slate-300 bg-white text-slate-900 focus:outline-none focus:ring-2 focus:ring-red-500/30"
  >
                  <option value="all">All Severities</option>
                  <option value="critical-high">Critical &amp; High</option>
                  <option value="critical-high-medium">Crit / High / Med</option>
                </select>
              </div>
            </div>

            <div className="pt-3 border-t border-slate-200 space-y-2">
              <div className="text-xs font-semibold text-slate-700">Included Standard Sections</div>
              {[
    ["includeExecutiveSummary", "Executive Summary & KPIs"],
    ["includeSeverityBreakdown", "Severity Distribution Chart"],
    ["includeScanScope", "Assessment Scope & Scans"],
    [
      "includeDetailedFindings",
      isFull ? `All Detailed Write-Ups (${preview.filteredFindings.length})` : "Key Critical & High Findings"
    ],
    ["includePlaybooks", `Patch Playbooks (${preview.playbooks.length} ready)`],
    ["includeFullInventory", "Complete Findings Register"]
  ].map(([key, label]) => <label
    key={key}
    className="flex items-center gap-2.5 text-xs text-slate-700 cursor-pointer select-none"
  >
                  <input
    type="checkbox"
    checked={isFull && key === "includeDetailedFindings" ? true : options[key]}
    disabled={isFull && key === "includeDetailedFindings"}
    onChange={(e) => update(key, e.target.checked)}
    className="rounded border-slate-300 bg-white text-red-600 focus:ring-red-500/30 disabled:opacity-60"
  />
                  {label}
                </label>)}
            </div>
          </div>

          {
    /* Right Document Preview */
  }
          <div className="lg:col-span-8 bg-slate-100 overflow-y-auto p-5">
            <div className="mx-auto max-w-3xl bg-white text-slate-900 rounded-lg border border-slate-300 shadow-lg overflow-hidden">
              <div className="bg-slate-900 text-slate-50 px-6 py-5 border-b-4 border-red-600">
                <div className="text-[10px] font-semibold tracking-widest uppercase text-slate-300">
                  NessusPulse · {options.classification} · {isFull ? "Full Detailed Report" : "Summarised Report"}
                </div>
                <h3 className="font-display text-xl font-bold mt-1 leading-tight">
                  {options.title || "Vulnerability Assessment Report"}
                </h3>
                <p className="text-xs text-slate-300 mt-1">
                  {preview.generatedDateLabel} · {scans.length} scan(s) · {preview.uniqueHosts.length} host(s) · {preview.filteredFindings.length} finding(s)
                </p>
              </div>

              <div className="p-6 space-y-6 text-xs">
                {
    /* Metadata Grid */
  }
                <div className="grid grid-cols-2 sm:grid-cols-4 gap-3 border border-slate-200 rounded-md p-3 bg-slate-50">
                  <div>
                    <div className="text-[10px] text-slate-500 uppercase">Organization</div>
                    <div className="font-medium text-slate-900 truncate">{options.organization || "Not specified"}</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500 uppercase">Prepared By</div>
                    <div className="font-medium text-slate-900 truncate">{options.preparedBy || "Security Engineering"}</div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500 uppercase">Report Mode</div>
                    <div className="font-semibold text-slate-900 truncate">
                      {isFull ? "Full Detailed" : "Summarised"}
                    </div>
                  </div>
                  <div>
                    <div className="text-[10px] text-slate-500 uppercase">Overall Risk</div>
                    <div className="font-bold" style={{ color: SEV_COLOR[preview.riskRating] }}>
                      {preview.riskRating.toUpperCase()}
                    </div>
                  </div>
                </div>

                {options.includeExecutiveSummary && <div className="space-y-3">
                    <h4 className="font-display text-sm font-semibold border-b border-slate-200 pb-1">
                      Executive Summary
                    </h4>
                    <div className="grid grid-cols-5 gap-2">
                      {[
    { label: "Total", value: preview.filteredFindings.length, color: "#0F172A" },
    { label: "Critical", value: preview.counts.Critical, color: "#B91C1C" },
    { label: "High", value: preview.counts.High, color: "#C2410C" },
    { label: "Open CVSS", value: preview.openCvss.toFixed(1), color: "#0F172A" },
    { label: "Resolved", value: preview.resolvedCount, color: "#16A34A" }
  ].map((kpi) => <div key={kpi.label} className="border border-slate-200 rounded p-2 bg-slate-50">
                          <div className="text-[10px] text-slate-500">{kpi.label}</div>
                          <div className="font-mono text-base font-bold tabular-nums" style={{ color: kpi.color }}>
                            {kpi.value}
                          </div>
                        </div>)}
                    </div>
                  </div>}

                {options.includeSeverityBreakdown && <div className="space-y-2">
                    <h4 className="font-display text-sm font-semibold border-b border-slate-200 pb-1">
                      Severity Distribution
                    </h4>
                    {["Critical", "High", "Medium", "Low", "Info"].map((sev) => {
    const val = preview.counts[sev];
    const width = val > 0 ? Math.max(3, Math.round(val / maxBar * 100)) : 0;
    return <div key={sev} className="grid grid-cols-[64px_1fr_44px] items-center gap-2">
                          <span className="font-semibold" style={{ color: SEV_COLOR[sev] }}>
                            {sev}
                          </span>
                          <div className="h-2.5 rounded-full bg-slate-100 overflow-hidden">
                            <div
      className="h-full rounded-full"
      style={{ width: `${width}%`, backgroundColor: SEV_COLOR[sev] }}
    />
                          </div>
                          <span className="font-mono text-right tabular-nums text-slate-600">{val}</span>
                        </div>;
  })}
                  </div>}

                {(options.includeDetailedFindings || isFull) && preview.detailedFindings.length > 0 && <div className="space-y-2.5">
                    <h4 className="font-display text-sm font-semibold border-b border-slate-200 pb-1">
                      {isFull ? `Detailed Vulnerability Analysis \u2014 All Findings (${preview.detailedFindings.length})` : `Key Critical & High Findings (${preview.detailedFindings.length})`}
                    </h4>
                    <div className="space-y-2.5">
                      {preview.detailedFindings.slice(0, previewLimit).map((f, idx) => <div
    key={f.id}
    className="border border-slate-200 rounded-md p-3 space-y-2"
    style={{ borderLeftWidth: "4px", borderLeftColor: SEV_COLOR[f.severity] }}
  >
                          <div className="flex items-baseline justify-between gap-2">
                            <span className="font-semibold text-slate-900">
                              <span style={{ color: SEV_COLOR[f.severity] }}>
                                {isFull ? `#${idx + 1} \xB7 ` : ""}[{f.severity} · {f.cvssScore.toFixed(1)}]
                              </span>{" "}
                              {f.pluginName}
                            </span>
                            <span className="font-mono text-[10px] text-slate-500 shrink-0">
                              {f.host}{f.port > 0 ? `:${f.port}` : ""}
                            </span>
                          </div>

                          {isFull ? <div className="space-y-1.5 text-[11px] text-slate-700">
                              <div className="grid grid-cols-2 sm:grid-cols-4 gap-2 bg-slate-50 border border-slate-200 rounded p-2 text-[10px]">
                                <div><span className="text-slate-500 block">Plugin / Family</span><span className="font-medium">{f.pluginId} · {f.family || "General"}</span></div>
                                <div><span className="text-slate-500 block">Service</span><span className="font-medium">{f.service || "\u2014"}</span></div>
                                <div><span className="text-slate-500 block">CVEs</span><span className="font-mono">{f.cves.join(", ") || "None"}</span></div>
                                <div><span className="text-slate-500 block">Exploit / Status</span><span className="font-medium">{f.exploitAvailable ? "Exploit Yes" : "No"} · {f.status}</span></div>
                              </div>
                              <div><strong className="text-slate-900">Synopsis:</strong> {f.synopsis}</div>
                              {f.description && <div><strong className="text-slate-900">Description:</strong> {f.description}</div>}
                              <div><strong className="text-slate-900">Risk &amp; Impact:</strong> {getRiskImpactExplanation(f)}</div>
                              {f.pluginOutput && <div>
                                  <strong className="text-slate-900">Scanner Evidence:</strong>
                                  <pre className="mt-1 p-2 rounded bg-slate-900 text-slate-100 font-mono text-[10px] overflow-x-auto whitespace-pre-wrap">
                                    {f.pluginOutput.slice(0, 320)}{f.pluginOutput.length > 320 ? "\u2026" : ""}
                                  </pre>
                                </div>}
                              <div><strong className="text-slate-900">Remediation:</strong> {f.solution}</div>
                              <div><strong className="text-slate-900">Verification:</strong> {getVerificationGuidance(f)}</div>
                            </div> : <p className="text-[11px] text-slate-600 line-clamp-2">{f.solution}</p>}
                        </div>)}
                      {preview.detailedFindings.length > previewLimit && <p className="text-[11px] text-slate-500 italic">
                          + {preview.detailedFindings.length - previewLimit} more {isFull ? "full detailed vulnerability write-up(s)" : "Critical/High finding(s)"} included in the exported report.
                        </p>}
                    </div>
                  </div>}

                {options.includeFullInventory && preview.filteredFindings.length > 0 && <div className="space-y-2">
                    <h4 className="font-display text-sm font-semibold border-b border-slate-200 pb-1">
                      Findings Register Preview
                    </h4>
                    <div className="overflow-x-auto border border-slate-200 rounded">
                      <table className="w-full text-left border-collapse text-[11px]">
                        <thead>
                          <tr className="bg-slate-900 text-white">
                            <th className="py-1.5 px-2">Severity</th>
                            <th className="py-1.5 px-2 text-right">CVSS</th>
                            <th className="py-1.5 px-2">Finding</th>
                            <th className="py-1.5 px-2">Host</th>
                            <th className="py-1.5 px-2">Status</th>
                          </tr>
                        </thead>
                        <tbody className="divide-y divide-slate-200">
                          {preview.filteredFindings.slice(0, 6).map((f) => <tr key={f.id}>
                              <td className="py-1.5 px-2 font-semibold" style={{ color: SEV_COLOR[f.severity] }}>
                                {f.severity}
                              </td>
                              <td className="py-1.5 px-2 text-right font-mono tabular-nums">
                                {f.cvssScore.toFixed(1)}
                              </td>
                              <td className="py-1.5 px-2 truncate max-w-[220px]">{f.pluginName}</td>
                              <td className="py-1.5 px-2 font-mono">{f.host}</td>
                              <td className="py-1.5 px-2">{f.status}</td>
                            </tr>)}
                        </tbody>
                      </table>
                    </div>
                    {preview.filteredFindings.length > 6 && <p className="text-[11px] text-slate-500 italic">
                        + {preview.filteredFindings.length - 6} additional row(s) included in exported file.
                      </p>}
                  </div>}

                {preview.filteredFindings.length === 0 && <p className="text-center text-slate-500 py-8">
                    No findings match the current severity filter.
                  </p>}
              </div>
            </div>
          </div>
        </div>

        {
    /* Footer Export Actions */
  }
        <div className="flex flex-col xl:flex-row xl:items-center xl:justify-between gap-3 px-6 py-4 border-t border-slate-200 bg-slate-50">
          <div className="text-xs text-slate-600 tabular-nums">
            <span className="font-semibold text-slate-900">
              {isFull ? "Full Detailed Report" : "Summarised Report"}
            </span>
            <span className="mx-1.5 text-slate-400">·</span>
            {preview.filteredFindings.length} finding(s)
            {isFull ? " with complete write-ups" : ""}
          </div>
          <div className="flex flex-wrap items-center gap-2">
            <button
    type="button"
    onClick={() => window.print()}
    disabled={preview.filteredFindings.length === 0}
    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 transition-colors disabled:opacity-40 whitespace-nowrap"
  >
              <Printer className="w-3.5 h-3.5" />
              Print
            </button>
            <button
    type="button"
    onClick={() => onExportCsv(preview.filteredFindings)}
    disabled={preview.filteredFindings.length === 0}
    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 transition-colors disabled:opacity-40 whitespace-nowrap"
  >
              <Download className="w-3.5 h-3.5" />
              CSV
            </button>
            <button
    type="button"
    onClick={onExportJson}
    disabled={findings.length === 0}
    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 transition-colors disabled:opacity-40 whitespace-nowrap"
  >
              <FileCode2 className="w-3.5 h-3.5" />
              JSON
            </button>
            <button
    type="button"
    onClick={handleDownloadText}
    disabled={preview.filteredFindings.length === 0}
    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 transition-colors disabled:opacity-40 whitespace-nowrap"
  >
              <FileText className="w-3.5 h-3.5" />
              TXT
            </button>
            <button
    type="button"
    onClick={handleDownloadMarkdown}
    disabled={preview.filteredFindings.length === 0}
    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-700 hover:bg-slate-100 transition-colors disabled:opacity-40 whitespace-nowrap"
  >
              <FileText className="w-3.5 h-3.5" />
              MD
            </button>
            <button
    type="button"
    onClick={handleDownloadHtml}
    disabled={preview.filteredFindings.length === 0}
    className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium rounded-lg border border-slate-300 bg-white text-slate-900 hover:bg-slate-100 transition-colors disabled:opacity-40 whitespace-nowrap"
  >
              <FileCode2 className="w-3.5 h-3.5" />
              HTML
            </button>
            <button
    type="button"
    onClick={handleDownloadPdf}
    disabled={isExporting || preview.filteredFindings.length === 0}
    className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium rounded-lg bg-red-600 text-white hover:bg-red-700 transition-colors disabled:opacity-50 whitespace-nowrap"
  >
              <Download className="w-3.5 h-3.5" />
              {isExporting ? "Generating PDF\u2026" : `PDF (${isFull ? "Full" : "Summary"})`}
            </button>
          </div>
        </div>
      </div>
    </div>;
}
export {
  ReportBuilderModal
};
