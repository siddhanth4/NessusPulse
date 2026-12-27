const CVE_MATCH = /CVE-\d{4}-\d{4,}/gi;
const IP_MATCH = /\b(?:\d{1,3}\.){3}\d{1,3}\b/;
function toSeverity(raw, cvss) {
  if (typeof raw === "string") {
    const v = raw.trim().toLowerCase();
    if (v === "critical" || v === "crit" || v === "4") return "Critical";
    if (v === "high" || v === "3") return "High";
    if (v === "medium" || v === "med" || v === "2") return "Medium";
    if (v === "low" || v === "1") return "Low";
    if (v === "info" || v === "informational" || v === "none" || v === "0") return "Info";
  } else if (typeof raw === "number") {
    if (raw >= 4) return "Critical";
    if (raw === 3) return "High";
    if (raw === 2) return "Medium";
    if (raw === 1) return "Low";
    return "Info";
  }
  if (typeof cvss === "number" && Number.isFinite(cvss)) {
    if (cvss >= 9) return "Critical";
    if (cvss >= 7) return "High";
    if (cvss >= 4) return "Medium";
    if (cvss > 0) return "Low";
  }
  return "Info";
}
function defaultCvss(severity) {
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
function extractCves(text) {
  const matches = text.match(CVE_MATCH);
  if (!matches) return [];
  return Array.from(new Set(matches.map((m) => m.toUpperCase()))).slice(0, 15);
}
function parseJsonPayload(input, fallbackName) {
  let data;
  try {
    data = JSON.parse(input);
  } catch {
    return null;
  }
  if (data && typeof data === "object" && !Array.isArray(data)) {
    const obj = data;
    if (Array.isArray(obj.findings)) {
      const findings = obj.findings.map((item) => mapGenericObject(item, "devtools-extractor")).filter((x) => x !== null);
      if (findings.length > 0) {
        const hosts = Array.from(new Set(findings.map((f) => f.host)));
        return {
          scanName: typeof obj.scanName === "string" && obj.scanName ? obj.scanName : fallbackName,
          target: typeof obj.target === "string" && obj.target ? obj.target : hosts.slice(0, 3).join(", "),
          formatDetected: "NessusPulse / Extractor JSON",
          findings,
          warnings: []
        };
      }
    }
    if (Array.isArray(obj.vulnerabilities)) {
      const infoObj = obj.info ?? {};
      const hostsArr = Array.isArray(obj.hosts) ? obj.hosts : [];
      const primaryHost = typeof infoObj.targets === "string" && infoObj.targets.split(",")[0].trim() || hostsArr[0] && String(hostsArr[0].hostname ?? hostsArr[0].host_ip ?? "") || "192.168.x.x";
      const findings = obj.vulnerabilities.map((v) => {
        if (!v || typeof v !== "object") return null;
        const row = v;
        const sev = toSeverity(row.severity, Number(row.score ?? row.cvss3_base_score));
        const cvss = Number.isFinite(Number(row.score ?? row.cvss3_base_score)) ? Number(row.score ?? row.cvss3_base_score) : defaultCvss(sev);
        const pluginName = String(row.plugin_name ?? row.name ?? "").trim();
        if (!pluginName) return null;
        return {
          pluginId: String(row.plugin_id ?? "0"),
          pluginName,
          severity: sev,
          cvssScore: Math.min(10, Math.max(0, cvss)),
          host: String(row.host ?? row.hostname ?? primaryHost),
          port: Number(row.port ?? 0) || 0,
          protocol: String(row.protocol ?? "tcp").toLowerCase(),
          service: String(row.service ?? "general"),
          family: String(row.plugin_family ?? "General"),
          cves: extractCves(`${pluginName} ${String(row.cve ?? "")}`),
          exploitAvailable: Boolean(row.exploit_available ?? row.epss_score),
          synopsis: `${sev} vulnerability detected via Nessus plugin ${String(row.plugin_id ?? "N/A")}.`,
          description: `${pluginName}. Count observed across scan: ${String(row.count ?? 1)}.`,
          solution: "Open the finding in Nessus Essentials or vendor advisory to confirm patch steps.",
          source: "devtools-extractor"
        };
      }).filter((x) => x !== null);
      if (findings.length > 0) {
        return {
          scanName: String(infoObj.name ?? fallbackName),
          target: String(infoObj.targets ?? primaryHost),
          formatDetected: "Raw Nessus REST /scans/{id} JSON",
          findings,
          warnings: [
            "Raw /scans/{id} summary omits per-host port output unless pulled with the DevTools extractor."
          ]
        };
      }
    }
  }
  if (Array.isArray(data)) {
    const findings = data.map((item) => mapGenericObject(item, "file-upload")).filter((x) => x !== null);
    if (findings.length > 0) {
      const hosts = Array.from(new Set(findings.map((f) => f.host)));
      return {
        scanName: fallbackName,
        target: hosts.slice(0, 3).join(", "),
        formatDetected: "JSON Array",
        findings,
        warnings: []
      };
    }
  }
  return null;
}
function mapGenericObject(raw, defaultSource) {
  if (!raw || typeof raw !== "object") return null;
  const obj = raw;
  const pluginName = String(
    obj.pluginName ?? obj.plugin_name ?? obj.name ?? obj.title ?? obj.vulnerability ?? ""
  ).trim();
  if (!pluginName) return null;
  const rawCvss = obj.cvssScore ?? obj.cvss ?? obj.cvss3_base_score ?? obj.score;
  const cvssNum = rawCvss !== void 0 ? Number(rawCvss) : NaN;
  const severity = toSeverity(obj.severity ?? obj.risk, Number.isFinite(cvssNum) ? cvssNum : void 0);
  const cvssScore = Number.isFinite(cvssNum) ? Math.min(10, Math.max(0, Number(cvssNum.toFixed(1)))) : defaultCvss(severity);
  const combinedText = `${pluginName} ${String(obj.cve ?? "")} ${Array.isArray(obj.cves) ? obj.cves.join(" ") : ""}`;
  const cves = extractCves(combinedText);
  return {
    id: typeof obj.id === "string" ? obj.id : void 0,
    pluginId: String(obj.pluginId ?? obj.plugin_id ?? obj.id ?? "0"),
    pluginName,
    severity,
    cvssScore,
    cvssVector: typeof obj.cvssVector === "string" && obj.cvssVector.trim() ? obj.cvssVector.trim() : typeof obj.cvss3_vector === "string" && obj.cvss3_vector.trim() ? obj.cvss3_vector.trim() : void 0,
    host: String(obj.host ?? obj.ip ?? obj.host_ip ?? obj.target ?? "192.168.146.x"),
    hostname: typeof obj.hostname === "string" ? obj.hostname : void 0,
    port: Number(obj.port ?? 0) || 0,
    protocol: String(obj.protocol ?? "tcp").toLowerCase(),
    service: String(obj.service ?? "general"),
    family: String(obj.family ?? obj.plugin_family ?? "General"),
    cves,
    exploitAvailable: Boolean(obj.exploitAvailable ?? obj.exploit_available ?? false),
    synopsis: String(obj.synopsis ?? "").trim() || `${severity} finding imported into NessusPulse.`,
    description: String(obj.description ?? "").trim() || `${pluginName} observed on ${String(obj.host ?? "target host")}.`,
    solution: String(obj.solution ?? "").trim() || "Consult vendor advisory and apply remediation updates before re-scanning.",
    pluginOutput: typeof obj.pluginOutput === "string" && obj.pluginOutput.trim() ? obj.pluginOutput.trim() : typeof obj.plugin_output === "string" && obj.plugin_output.trim() ? obj.plugin_output.trim() : void 0,
    source: defaultSource
  };
}
function parseNessusXml(input, fallbackName) {
  if (!input.includes("<ReportItem") && !input.includes("<NessusClientData")) {
    return null;
  }
  const parser = new DOMParser();
  const doc = parser.parseFromString(input, "text/xml");
  if (doc.querySelector("parsererror")) return null;
  const reportName = doc.querySelector("Report")?.getAttribute("name") || fallbackName;
  const hostNodes = Array.from(doc.querySelectorAll("ReportHost"));
  const findings = [];
  for (const hostNode of hostNodes) {
    const hostNameAttr = hostNode.getAttribute("name") || "unknown-host";
    let hostIp = hostNameAttr;
    for (const tag of Array.from(hostNode.querySelectorAll("HostProperties > tag"))) {
      if (tag.getAttribute("name") === "host-ip" && tag.textContent?.trim()) {
        hostIp = tag.textContent.trim();
      }
    }
    for (const item of Array.from(hostNode.querySelectorAll("ReportItem"))) {
      const pluginId = item.getAttribute("pluginID") || "0";
      const pluginName = item.getAttribute("pluginName") || "Unnamed Plugin";
      const severity = toSeverity(item.getAttribute("severity"));
      const port = Number(item.getAttribute("port") || "0") || 0;
      const protocol = (item.getAttribute("protocol") || "tcp").toLowerCase();
      const service = item.getAttribute("svc_name") || "general";
      const family = item.getAttribute("pluginFamily") || "General";
      const cvssText = item.querySelector("cvss3_base_score")?.textContent || item.querySelector("cvss_base_score")?.textContent;
      const cvssScore = cvssText && Number.isFinite(Number(cvssText)) ? Number(cvssText) : defaultCvss(severity);
      const cves = Array.from(item.querySelectorAll("cve")).map((c) => (c.textContent || "").trim().toUpperCase()).filter((c) => /^CVE-\d{4}-\d{4,}$/.test(c));
      const exploit = item.querySelector("exploit_available")?.textContent?.toLowerCase() === "true";
      findings.push({
        pluginId,
        pluginName,
        severity,
        cvssScore,
        host: hostIp,
        hostname: hostNameAttr !== hostIp ? hostNameAttr : void 0,
        port,
        protocol,
        service,
        family,
        cves,
        exploitAvailable: exploit,
        synopsis: item.querySelector("synopsis")?.textContent?.trim() || "",
        description: item.querySelector("description")?.textContent?.trim() || "",
        solution: item.querySelector("solution")?.textContent?.trim() || "",
        pluginOutput: item.querySelector("plugin_output")?.textContent?.trim() || void 0,
        source: "file-upload"
      });
    }
  }
  if (findings.length === 0) return null;
  const hosts = Array.from(new Set(findings.map((f) => f.host)));
  return {
    scanName: reportName,
    target: hosts.slice(0, 3).join(", "),
    formatDetected: "Nessus XML (.nessus)",
    findings,
    warnings: []
  };
}
function splitCsvLine(line) {
  const out = [];
  let current = "";
  let inQuotes = false;
  for (let i = 0; i < line.length; i += 1) {
    const ch = line[i];
    if (ch === '"') {
      if (inQuotes && line[i + 1] === '"') {
        current += '"';
        i += 1;
      } else {
        inQuotes = !inQuotes;
      }
    } else if (ch === "," && !inQuotes) {
      out.push(current.trim());
      current = "";
    } else {
      current += ch;
    }
  }
  out.push(current.trim());
  return out;
}
function parseCsvOrTsv(input, fallbackName) {
  const lines = input.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length < 2) return null;
  const isTab = lines[0].includes("	");
  const splitRow = (line) => isTab ? line.split("	").map((c) => c.trim()) : splitCsvLine(line);
  const headerCells = splitRow(lines[0]).map((h) => h.toLowerCase().replace(/[^a-z0-9]/g, ""));
  const hasKnownHeader = headerCells.some(
    (h) => ["pluginid", "risk", "severity", "name", "pluginname", "cvss", "host", "cve"].includes(h)
  );
  if (!hasKnownHeader) return null;
  const colIndex = (candidates) => headerCells.findIndex((h) => candidates.includes(h));
  const idxPluginId = colIndex(["pluginid", "id", "plugin"]);
  const idxName = colIndex(["name", "pluginname", "title", "vulnerability"]);
  const idxRisk = colIndex(["risk", "severity", "level"]);
  const idxCvss = colIndex(["cvss", "cvssscore", "cvss3basescore", "cvssv3basescore", "score"]);
  const idxHost = colIndex(["host", "ip", "ipaddress", "target"]);
  const idxPort = colIndex(["port"]);
  const idxProto = colIndex(["protocol", "proto"]);
  const idxService = colIndex(["service", "svc"]);
  const idxFamily = colIndex(["family", "pluginfamily"]);
  const idxCve = colIndex(["cve", "cves"]);
  const idxSynopsis = colIndex(["synopsis", "summary"]);
  const idxDesc = colIndex(["description", "desc"]);
  const idxSolution = colIndex(["solution", "remediation"]);
  const idxOutput = colIndex(["pluginoutput", "output", "evidence"]);
  const idxCvssVector = colIndex(["cvssvector", "cvss3vector", "cvssv3vector"]);
  const findings = [];
  for (let i = 1; i < lines.length; i += 1) {
    const cols = splitRow(lines[i]);
    if (cols.length < 2) continue;
    const pluginName = (idxName >= 0 ? cols[idxName] : cols[1]) || "";
    if (!pluginName) continue;
    const cvssRaw = idxCvss >= 0 ? Number(cols[idxCvss]) : NaN;
    const severity = toSeverity(
      idxRisk >= 0 ? cols[idxRisk] : void 0,
      Number.isFinite(cvssRaw) ? cvssRaw : void 0
    );
    findings.push({
      pluginId: idxPluginId >= 0 && cols[idxPluginId] ? cols[idxPluginId] : String(i),
      pluginName,
      severity,
      cvssScore: Number.isFinite(cvssRaw) ? Math.min(10, Math.max(0, cvssRaw)) : defaultCvss(severity),
      cvssVector: idxCvssVector >= 0 && cols[idxCvssVector] ? cols[idxCvssVector] : void 0,
      host: idxHost >= 0 && cols[idxHost] ? cols[idxHost] : "192.168.146.x",
      port: idxPort >= 0 ? Number(cols[idxPort]) || 0 : 0,
      protocol: idxProto >= 0 && cols[idxProto] ? cols[idxProto].toLowerCase() : "tcp",
      service: idxService >= 0 && cols[idxService] ? cols[idxService] : "general",
      family: idxFamily >= 0 && cols[idxFamily] ? cols[idxFamily] : "General",
      cves: extractCves(`${idxCve >= 0 ? cols[idxCve] || "" : ""} ${pluginName}`),
      exploitAvailable: severity === "Critical" && /rce|backdoor|overflow|injection|shell/i.test(pluginName),
      synopsis: idxSynopsis >= 0 ? cols[idxSynopsis] || "" : "",
      description: idxDesc >= 0 ? cols[idxDesc] || "" : "",
      solution: idxSolution >= 0 ? cols[idxSolution] || "" : "",
      pluginOutput: idxOutput >= 0 && cols[idxOutput] ? cols[idxOutput] : void 0,
      source: isTab ? "paste-import" : "file-upload"
    });
  }
  if (findings.length === 0) return null;
  const hosts = Array.from(new Set(findings.map((f) => f.host)));
  return {
    scanName: fallbackName,
    target: hosts.slice(0, 3).join(", "),
    formatDetected: isTab ? "Tab-Separated Table Paste" : "CSV Spreadsheet",
    findings,
    warnings: []
  };
}
function parseRawWebUiPaste(input, fallbackName, defaultHost) {
  const lines = input.split(/\r?\n/).map((l) => l.trim()).filter(Boolean);
  if (lines.length === 0) return null;
  const findings = [];
  const severityRegex = /\b(Critical|High|Medium|Low|Info|Informational)\b/i;
  const cvssRegex = /\b(10(?:\.0)?|[0-9]\.[0-9])\b/;
  for (let i = 0; i < lines.length; i += 1) {
    const line = lines[i];
    if (/^(severity|name|family|count|plugin\s*id|cvss|vpr)$/i.test(line)) continue;
    const sevMatch = line.match(severityRegex);
    if (sevMatch) {
      const severity = toSeverity(sevMatch[1]);
      const rest = line.replace(sevMatch[0], "").trim();
      if (rest.length >= 4) {
        const cvssMatch = rest.match(cvssRegex);
        const cvssScore = cvssMatch ? Number(cvssMatch[1]) : defaultCvss(severity);
        const ipMatch = rest.match(IP_MATCH);
        const portMatch = rest.match(/:(\d{1,5})\b/);
        const cleanedTitle = rest.replace(ipMatch?.[0] || "", "").replace(cvssMatch?.[0] || "", "").replace(/^[\s|·\-:,]+|[\s|·\-:,]+$/g, "").trim();
        if (cleanedTitle.length >= 3) {
          findings.push({
            pluginId: String(9e4 + i),
            pluginName: cleanedTitle.slice(0, 200),
            severity,
            cvssScore: Number.isFinite(cvssScore) ? Math.min(10, Math.max(0, cvssScore)) : defaultCvss(severity),
            host: ipMatch ? ipMatch[0] : defaultHost,
            port: portMatch ? Number(portMatch[1]) : 0,
            protocol: "tcp",
            service: "general",
            family: "Web UI Paste",
            cves: extractCves(line),
            exploitAvailable: severity === "Critical" && /rce|backdoor|execution|shell|injection/i.test(cleanedTitle),
            synopsis: `${severity} finding copied from Nessus Essentials web interface.`,
            description: line,
            solution: "Open this plugin inside Nessus Essentials to view vendor-specific remediation steps.",
            source: "paste-import"
          });
        }
      } else if (i + 1 < lines.length && !severityRegex.test(lines[i + 1])) {
        const nextTitle = lines[i + 1];
        const maybeCvss = lines[i + 2]?.match(cvssRegex);
        const maybeIp = lines.slice(i + 1, i + 4).join(" ").match(IP_MATCH);
        const cvssScore = maybeCvss ? Number(maybeCvss[1]) : defaultCvss(severity);
        findings.push({
          pluginId: String(9e4 + i),
          pluginName: nextTitle.slice(0, 200),
          severity,
          cvssScore,
          host: maybeIp ? maybeIp[0] : defaultHost,
          port: 0,
          protocol: "tcp",
          service: "general",
          family: lines[i + 2] && !severityRegex.test(lines[i + 2]) && lines[i + 2].length < 48 ? lines[i + 2] : "Web UI Paste",
          cves: extractCves(lines.slice(i, i + 3).join(" ")),
          exploitAvailable: severity === "Critical",
          synopsis: `${severity} finding copied from Nessus Essentials web interface.`,
          description: `${nextTitle}. Captured directly from the free-tier scan table.`,
          solution: "Verify patch instructions in Nessus Essentials plugin details.",
          source: "paste-import"
        });
        i += 1;
      }
    }
  }
  if (findings.length === 0) return null;
  const hosts = Array.from(new Set(findings.map((f) => f.host)));
  return {
    scanName: fallbackName,
    target: hosts.slice(0, 3).join(", "),
    formatDetected: "Nessus Essentials Web UI Copy-Paste",
    findings,
    warnings: [
      "Parsed from copied UI text. For exact plugin IDs, ports, and solutions, use the Kali DevTools Extractor script."
    ]
  };
}
function parseNessusInput(rawInput, options) {
  const trimmed = rawInput.trim();
  if (!trimmed) return null;
  const scanName = options?.scanName?.trim() || `Nessus Import ${(/* @__PURE__ */ new Date()).toLocaleDateString()}`;
  const defaultHost = options?.defaultHost?.trim() || "192.168.146.132";
  return parseJsonPayload(trimmed, scanName) || parseNessusXml(trimmed, scanName) || parseCsvOrTsv(trimmed, scanName) || parseRawWebUiPaste(trimmed, scanName, defaultHost);
}
function csvCell(value) {
  let str = String(value ?? "");
  if (/^[=+\-@\t\r]/.test(str)) {
    str = `'${str}`;
  }
  return `"${str.replace(/"/g, '""')}"`;
}
function exportFindingsCsv(findings) {
  const headers = [
    "Scan",
    "Severity",
    "CVSS",
    "Plugin ID",
    "Title",
    "Host",
    "Port",
    "Protocol",
    "Service",
    "Family",
    "CVEs",
    "Exploit Available",
    "Status",
    "Synopsis",
    "Solution",
    "Last Seen"
  ];
  const rows = findings.map(
    (f) => [
      f.scanName,
      f.severity,
      f.cvssScore.toFixed(1),
      f.pluginId,
      f.pluginName,
      f.host,
      f.port,
      f.protocol,
      f.service,
      f.family,
      f.cves.join("; "),
      f.exploitAvailable ? "Yes" : "No",
      f.status,
      f.synopsis,
      f.solution,
      f.lastSeen
    ].map(csvCell).join(",")
  );
  return [headers.map(csvCell).join(","), ...rows].join("\r\n");
}
export {
  exportFindingsCsv,
  parseNessusInput
};
