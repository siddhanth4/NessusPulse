export const VALID_SEVERITIES = new Set(["Critical", "High", "Medium", "Low", "Info"]);
export const VALID_STATUSES = new Set(["Open", "In Progress", "Resolved", "Accepted"]);
export const VALID_SOURCES = new Set([
  "sample",
  "kali-bridge",
  "devtools-extractor",
  "paste-import",
  "file-upload",
  "manual",
  "test-stream"
]);
export const ALLOWED_TARGET_OS = new Set([
  "Ubuntu / Debian Linux",
  "Kali Linux / Lab VM",
  "RHEL / CentOS / Rocky",
  "Windows Server / 10 / 11",
  "Docker / Container"
]);

const CVE_REGEX = /^CVE-\d{4}-\d{4,}$/i;

export function cleanStr(value, maxLen, fallback = "") {
  if (typeof value !== "string") {
    if (typeof value === "number" && Number.isFinite(value)) {
      return String(value).slice(0, maxLen);
    }
    return fallback;
  }
  return value.replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, "").trim().slice(0, maxLen);
}

export function clampNum(value, min, max, fallback) {
  const num = typeof value === "number" ? value : Number(value);
  if (!Number.isFinite(num)) return fallback;
  return Math.min(max, Math.max(min, num));
}

export function normalizeSeverity(value, cvssScore) {
  if (typeof value === "string") {
    const lower = value.trim().toLowerCase();
    if (lower === "critical" || lower === "4") return "Critical";
    if (lower === "high" || lower === "3") return "High";
    if (lower === "medium" || lower === "med" || lower === "2") return "Medium";
    if (lower === "low" || lower === "1") return "Low";
    if (lower === "info" || lower === "informational" || lower === "none" || lower === "0") {
      return "Info";
    }
  } else if (typeof value === "number") {
    if (value >= 4) return "Critical";
    if (value === 3) return "High";
    if (value === 2) return "Medium";
    if (value === 1) return "Low";
    return "Info";
  }
  if (typeof cvssScore === "number") {
    if (cvssScore >= 9) return "Critical";
    if (cvssScore >= 7) return "High";
    if (cvssScore >= 4) return "Medium";
    if (cvssScore > 0) return "Low";
  }
  return "Info";
}

export function defaultCvssForSeverity(severity) {
  switch (severity) {
    case "Critical":
      return 9.4;
    case "High":
      return 7.5;
    case "Medium":
      return 5.3;
    case "Low":
      return 3.1;
    default:
      return 0;
  }
}

export function normalizeIso(value, fallback) {
  if (typeof value !== "string") return fallback;
  const parsed = Date.parse(value);
  if (Number.isNaN(parsed)) return fallback;
  return new Date(parsed).toISOString();
}

export function formatTimeLabel(iso) {
  const d = new Date(iso);
  return d.toLocaleTimeString("en-US", { hour: "2-digit", minute: "2-digit", hour12: false });
}

export function computeTimelinePoint(findings, iso) {
  let critical = 0;
  let high = 0;
  let medium = 0;
  let low = 0;
  let info = 0;
  for (const f of findings) {
    if (f.severity === "Critical") critical += 1;
    else if (f.severity === "High") high += 1;
    else if (f.severity === "Medium") medium += 1;
    else if (f.severity === "Low") low += 1;
    else info += 1;
  }
  return {
    timestamp: iso,
    label: formatTimeLabel(iso),
    critical,
    high,
    medium,
    low,
    info,
    total: findings.length
  };
}

export function recomputeScanCounts(state) {
  const counts = new Map();
  for (const f of state.findings) {
    counts.set(f.scanId, (counts.get(f.scanId) ?? 0) + 1);
  }
  state.scans = state.scans.map((scan) => ({
    ...scan,
    findingCount: counts.get(scan.id) ?? 0
  }));
}

export function sanitizeIncomingFinding(raw, scanId, scanName, defaultSource, nowIso) {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw;
  const pluginName = cleanStr(
    obj.pluginName ?? obj.plugin_name ?? obj.name ?? obj.title ?? obj.vulnerability,
    240
  );
  if (!pluginName) return null;
  const pluginId = cleanStr(obj.pluginId ?? obj.plugin_id ?? obj.id, 40) || "0";
  const host = cleanStr(obj.host ?? obj.ip ?? obj.host_ip ?? obj.target, 128) || "unknown-host";
  const hostname = cleanStr(obj.hostname ?? obj.host_name ?? obj.fqdn, 128) || undefined;
  const port = Math.round(clampNum(obj.port, 0, 65535, 0));
  const protocol = cleanStr(obj.protocol ?? obj.proto, 12, "tcp").toLowerCase() || "tcp";
  const service = cleanStr(obj.service ?? obj.svc_name, 40, port === 0 ? "general" : "unknown");
  const family = cleanStr(obj.family ?? obj.plugin_family, 80, "General");
  const rawCvss = obj.cvssScore ?? obj.cvss ?? obj.cvss3_base_score ?? obj.cvss_base_score;
  const severity = normalizeSeverity(
    obj.severity,
    rawCvss !== undefined ? Number(rawCvss) : undefined
  );
  const cvssScore =
    rawCvss !== undefined && Number.isFinite(Number(rawCvss))
      ? Number(clampNum(rawCvss, 0, 10, defaultCvssForSeverity(severity)).toFixed(1))
      : defaultCvssForSeverity(severity);

  let cves = [];
  if (Array.isArray(obj.cves)) {
    cves = obj.cves
      .map((c) => cleanStr(c, 32).toUpperCase())
      .filter((c) => CVE_REGEX.test(c))
      .slice(0, 15);
  } else if (typeof obj.cve === "string" && obj.cve.trim()) {
    cves = obj.cve
      .split(/[\s,;]+/)
      .map((c) => c.trim().toUpperCase())
      .filter((c) => CVE_REGEX.test(c))
      .slice(0, 15);
  }

  const rawStatus = cleanStr(obj.status, 24);
  const status = VALID_STATUSES.has(rawStatus) ? rawStatus : "Open";
  const rawSource = cleanStr(obj.source, 32);
  const source = VALID_SOURCES.has(rawSource) ? rawSource : defaultSource;
  const dedupeId = cleanStr(obj.id, 180) || `${scanId}:${host}:${port}:${protocol}:${pluginId}`;
  const firstSeen = normalizeIso(obj.firstSeen, nowIso);
  const lastSeen = normalizeIso(obj.lastSeen, nowIso);

  return {
    id: dedupeId,
    scanId,
    scanName,
    pluginId,
    pluginName,
    severity: VALID_SEVERITIES.has(severity) ? severity : "Info",
    cvssScore,
    cvssVector: cleanStr(obj.cvssVector ?? obj.cvss3_vector, 100) || undefined,
    host,
    hostname,
    port,
    protocol,
    service,
    family,
    cves: Array.from(new Set(cves)),
    exploitAvailable: Boolean(obj.exploitAvailable ?? obj.exploit_available ?? false),
    synopsis: cleanStr(obj.synopsis, 600) || `${severity} finding reported by Nessus plugin ${pluginId}.`,
    description:
      cleanStr(obj.description, 2500) ||
      `${pluginName} detected on ${host}:${port}/${protocol}. Review service exposure and apply remediation guidance.`,
    solution:
      cleanStr(obj.solution, 1500) ||
      "Review vendor advisories, patch the affected component, and re-run the Nessus scan to confirm remediation.",
    pluginOutput: cleanStr(obj.pluginOutput ?? obj.plugin_output, 2000) || undefined,
    status,
    firstSeen,
    lastSeen,
    source
  };
}
