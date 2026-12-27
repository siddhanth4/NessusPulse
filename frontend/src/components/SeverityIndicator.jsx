const SEVERITY_TEXT = {
  Critical: "text-red-600 dark:text-red-400",
  High: "text-orange-600 dark:text-orange-400",
  Medium: "text-amber-600 dark:text-amber-400",
  Low: "text-blue-600 dark:text-blue-400",
  Info: "text-slate-600 dark:text-slate-400"
};
const SEVERITY_SQUARE = {
  Critical: "bg-red-600 dark:bg-red-500",
  High: "bg-orange-600 dark:bg-orange-500",
  Medium: "bg-amber-500 dark:bg-amber-400",
  Low: "bg-blue-600 dark:bg-blue-500",
  Info: "bg-slate-400 dark:bg-slate-500"
};
function SeverityIndicator({ severity }) {
  return <span className={`inline-flex items-center gap-2 text-xs font-semibold whitespace-nowrap ${SEVERITY_TEXT[severity]}`}>
      <span className={`h-2 w-2 rounded-[2px] shrink-0 ${SEVERITY_SQUARE[severity]}`} aria-hidden="true" />
      {severity}
    </span>;
}
const STATUS_TEXT = {
  Open: "text-red-700 dark:text-red-300",
  "In Progress": "text-amber-700 dark:text-amber-300",
  Resolved: "text-emerald-700 dark:text-emerald-400",
  Accepted: "text-slate-600 dark:text-slate-400"
};
function StatusLabel({ status }) {
  return <span className={`text-xs font-medium whitespace-nowrap ${STATUS_TEXT[status]}`}>{status}</span>;
}
function formatRelativeTime(iso) {
  const diffMs = Date.now() - Date.parse(iso);
  if (Number.isNaN(diffMs) || diffMs < 0) return "just now";
  const mins = Math.floor(diffMs / 6e4);
  if (mins < 1) return "just now";
  if (mins < 60) return `${mins}m ago`;
  const hours = Math.floor(mins / 60);
  if (hours < 24) return `${hours}h ago`;
  return `${Math.floor(hours / 24)}d ago`;
}
function buildSafeNvdUrl(cve) {
  const normalized = cve.trim().toUpperCase();
  if (!/^CVE-\d{4}-\d{4,}$/.test(normalized)) return null;
  return `https://nvd.nist.gov/vuln/detail/${encodeURIComponent(normalized)}`;
}
export {
  SeverityIndicator,
  StatusLabel,
  buildSafeNvdUrl,
  formatRelativeTime
};
